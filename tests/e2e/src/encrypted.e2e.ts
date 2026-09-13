/**
 * External-encrypted bucket mode (ADR-001 §5).
 *
 * The object API itself is covered by the CRUD, multipart and presigned suites, which run
 * against this bucket exactly as they run against an internal and a plain external one —
 * that is the mode's central claim, and it is made there rather than restated here.
 *
 * What is left is everything that is only true of *this* mode: that the tenant's own view
 * of their backend shows nothing but opaque names and ciphertext, that a range GET reads
 * back correctly across chunk and part boundaries, that pre-existing backend content is
 * not adopted, and that no key material ever reaches a log.
 *
 * `tenant-sealed` is the tenant's own bucket here: the suite reaches it with the
 * backend's root credential, exactly as its owner would, with no Confidential S3 in the
 * way.
 */

import { readFileSync } from 'node:fs';
import {
  CompleteMultipartUploadCommand,
  CreateMultipartUploadCommand,
  DeleteObjectCommand,
  GetObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  UploadPartCommand,
} from '@aws-sdk/client-s3';
import { ACCOUNTS, backendClient, body, clientFor, EXTERNAL, failure, filler } from './harness';

const s3 = clientFor(ACCOUNTS.full);
const backend = backendClient();

const BUCKET = EXTERNAL.sealed.name;
const BACKEND_BUCKET = EXTERNAL.sealed.backendBucket;
/** Must match `encryption.chunk_size` in `gateway.e2e.yaml`. */
const CHUNK = 64 * 1024;
/** AES-GCM's tag, one per chunk. */
const TAG = 16;
/** S3 requires every part but the last to be at least 5 MiB. */
const PART_SIZE = 5 * 1024 * 1024;

/** Everything the backend's owner can see in the bucket. */
async function backendKeys(): Promise<string[]> {
  const listed = await backend.send(new ListObjectsV2Command({ Bucket: BACKEND_BUCKET }));
  return (listed.Contents ?? []).map((object) => object.Key as string);
}

describe('what the backend owner can see', () => {
  it('stores ciphertext under an opaque name and nothing else', async () => {
    const payload = filler(3 * CHUNK + 1234);
    // The whole suite shares this bucket, so the object under test is the key that was
    // not there a moment ago — not simply the first one the backend happens to list.
    const before = new Set(await backendKeys());
    await s3.send(
      new PutObjectCommand({
        Bucket: BUCKET,
        Key: 'finance/2026/q3 salaries.csv',
        Body: payload,
        ContentType: 'text/csv',
      }),
    );

    const keys = await backendKeys();
    const added = keys.filter((key) => !before.has(key));
    expect(added).toHaveLength(1);

    for (const key of keys) {
      // Every object is under the one prefix, with a name that says nothing.
      expect(key.startsWith('__swarm_encrypted/'), key).toBe(true);
      expect(key).not.toContain('finance');
      expect(key).not.toContain('salaries');
      expect(key).not.toContain('csv');
      // Opaque: random hex, no structure a backend owner could read anything out of.
      expect(key.slice('__swarm_encrypted/'.length)).toMatch(/^[0-9a-f]{32}$/);
    }

    // And the bytes under that name are not the bytes the client wrote.
    const stored = await backend.send(new GetObjectCommand({ Bucket: BACKEND_BUCKET, Key: added[0] }));
    const ciphertext = await body(stored.Body);

    expect(ciphertext.includes(payload.subarray(0, 64))).toBe(false);
    // A tag per chunk is the only thing the length leaks.
    expect(ciphertext.length).toBe(payload.length + Math.ceil(payload.length / CHUNK) * TAG);
    // The object's real content type is ours to know; the backend is told nothing.
    expect(stored.ContentType).not.toBe('text/csv');
  });

  it('never learns an object name, even from the listing the client gets', async () => {
    await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: 'named/report.pdf', Body: 'x' }));

    // The client's listing is answered from the Postgres index, which is the only place
    // the name exists.
    const listed = await s3.send(new ListObjectsV2Command({ Bucket: BUCKET, Prefix: 'named/' }));
    expect(listed.Contents?.map((object) => object.Key)).toContain('named/report.pdf');

    expect((await backendKeys()).join(' ')).not.toContain('report');
  });

  it('does not adopt content that was already on the backend', async () => {
    // ADR-001 §3: an encrypted bucket's contents are what this deployment sealed, and
    // nothing else. Bytes the gateway did not write are bytes it cannot open.
    await backend.send(new PutObjectCommand({ Bucket: BACKEND_BUCKET, Key: 'legacy/old.txt', Body: 'was here first' }));

    const listed = await s3.send(new ListObjectsV2Command({ Bucket: BUCKET, Prefix: 'legacy/' }));
    expect(listed.Contents ?? []).toEqual([]);

    const refused = await failure(s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'legacy/old.txt' })));
    expect(refused.status).toBe(404);
    expect(refused.name).toBe('NoSuchKey');
  });

  it('is left with no ciphertext once an object is deleted', async () => {
    await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: 'doomed.bin', Body: filler(CHUNK * 2) }));
    const before = await backendKeys();

    await s3.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: 'doomed.bin' }));

    const after = await backendKeys();
    expect(after.length).toBe(before.length - 1);
  });
});

describe('reading an encrypted object', () => {
  const key = 'ranges/blob.bin';
  const payload = filler(3 * CHUNK + 777);

  beforeAll(async () => {
    await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: key, Body: payload }));
  });

  it.each([
    ['the first bytes', 0, 99],
    ['a range inside one chunk', CHUNK + 10, CHUNK + 20],
    ['a range across a chunk boundary', CHUNK - 5, CHUNK + 5],
    ['a range spanning three chunks', 10, 2 * CHUNK + 10],
    ['the final partial chunk', 3 * CHUNK, 3 * CHUNK + 776],
    ['the last byte alone', payload.length - 1, payload.length - 1],
  ])('serves %s', async (_what, first, last) => {
    const ranged = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key, Range: `bytes=${first}-${last}` }));

    expect(ranged.ContentLength).toBe(last - first + 1);
    expect(ranged.ContentRange).toBe(`bytes ${first}-${last}/${payload.length}`);
    expect(await body(ranged.Body)).toEqual(payload.subarray(first, last + 1));
  });

  it('refuses a range that lies past the end of the object', async () => {
    const refused = await failure(
      s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key, Range: `bytes=${payload.length}-` })),
    );
    expect(refused.status).toBe(416);
  });

  it('reports the plaintext length, not the ciphertext length', async () => {
    const whole = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key }));
    expect(whole.ContentLength).toBe(payload.length);
    expect(await body(whole.Body)).toEqual(payload);
  });
});

describe('a multipart object', () => {
  it('reads back across the seam between two parts', async () => {
    // The parts were sealed in different nonce slots and are different runs of chunks,
    // so a range that crosses the seam is where the layout arithmetic earns its keep.
    const key = 'multipart/seamed.bin';
    const first = filler(PART_SIZE);
    const second = filler(3 * CHUNK);
    const whole = Buffer.concat([first, second]);

    const created = await s3.send(new CreateMultipartUploadCommand({ Bucket: BUCKET, Key: key }));
    const parts = [];
    for (const [index, part] of [first, second].entries()) {
      const uploaded = await s3.send(
        new UploadPartCommand({
          Bucket: BUCKET,
          Key: key,
          UploadId: created.UploadId,
          PartNumber: index + 1,
          Body: part,
        }),
      );
      parts.push({ ETag: uploaded.ETag, PartNumber: index + 1 });
    }
    await s3.send(
      new CompleteMultipartUploadCommand({
        Bucket: BUCKET,
        Key: key,
        UploadId: created.UploadId,
        MultipartUpload: { Parts: parts },
      }),
    );

    const seam = await s3.send(
      new GetObjectCommand({ Bucket: BUCKET, Key: key, Range: `bytes=${PART_SIZE - 100}-${PART_SIZE + 99}` }),
    );
    expect(await body(seam.Body)).toEqual(whole.subarray(PART_SIZE - 100, PART_SIZE + 100));

    const everything = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key }));
    expect(everything.ContentLength).toBe(whole.length);
    expect(await body(everything.Body)).toEqual(whole);
  });
});

describe('key material', () => {
  it('never appears in the gateway log', async () => {
    // Asserted against the real log of this run, after every other spec has driven
    // traffic through the encrypted path.
    const logPath = process.env.E2E_GATEWAY_LOG;
    expect(logPath, 'E2E_GATEWAY_LOG is not set — run this suite through tests/e2e/run.sh').toBeTruthy();

    await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: 'logged.txt', Body: 'x' }));
    const log = readFileSync(logPath as string, 'utf8');

    expect(log).not.toContain(process.env.E2E_MASTER_KEY);
    // Nor the wrapped forms, which are only useful with the master key but have no
    // business being printed either.
    expect(log).not.toContain('v1:bucket.kek:');
  });
});
