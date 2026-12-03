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
 * not adopted, that a signed `aws-chunked` body is sealed only once its chain has
 * verified, and that no key material ever reaches a log.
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
  paginateListObjectsV2,
  UploadPartCommand,
} from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import {
  chunkedUpload,
  corrupt,
  corruptLastSignature,
  crc32,
  errorCode,
  put,
  putInTwoWrites,
  type Upload,
} from './chunked-upload';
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

describe('the listing this mode answers from its own index', () => {
  const prefix = 'paged-zero/';

  beforeAll(async () => {
    for (const name of ['a.txt', 'b.txt']) {
      await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: `${prefix}${name}`, Body: name }));
    }
  });

  it('terminates a listing that asked for a page of nothing', async () => {
    // `MaxKeys=0` is a request an SDK generates from a page size computed to zero, and
    // AWS answers it with `KeyCount: 0` and `IsTruncated: false`. What it used to produce
    // here is not an error a client reports: a truncated empty page has no key to resume
    // after, so a client paging until `IsTruncated` is false pages forever.
    //
    // Only this mode, because only this mode answers the listing itself — on an internal
    // or a plain external bucket the request is forwarded, and `max-keys=0` is then the
    // backend's to answer. Garage reads it as 1 and hands back one key and a token, which
    // is not what AWS answers but does terminate; reinterpreting a backend's own listing
    // is not this gateway's job.
    const empty = await s3.send(new ListObjectsV2Command({ Bucket: BUCKET, Prefix: prefix, MaxKeys: 0 }));
    expect(empty.KeyCount).toBe(0);
    expect(empty.Contents ?? []).toEqual([]);
    expect(empty.IsTruncated ?? false).toBe(false);
    expect(empty.NextContinuationToken).toBeUndefined();

    // And resumed from a real token, which is the shape that spins even for a client
    // paging on the token: the answer must not hand that token straight back.
    const first = await s3.send(new ListObjectsV2Command({ Bucket: BUCKET, Prefix: prefix, MaxKeys: 1 }));
    expect(first.NextContinuationToken).toBeTruthy();
    const resumed = await s3.send(
      new ListObjectsV2Command({
        Bucket: BUCKET,
        Prefix: prefix,
        MaxKeys: 0,
        ContinuationToken: first.NextContinuationToken,
      }),
    );
    expect(resumed.IsTruncated ?? false).toBe(false);
    expect(resumed.NextContinuationToken).toBeUndefined();

    // The SDK's own paginator, driven the way a page size computed to zero reaches it.
    // Bounded, so that a listing which does not terminate fails this assertion rather
    // than the suite's timeout.
    const pages = [];
    for await (const page of paginateListObjectsV2({ client: s3, pageSize: 0 }, { Bucket: BUCKET, Prefix: prefix })) {
      pages.push(page);
      if (pages.length === 5) {
        break;
      }
    }
    expect(pages).toHaveLength(1);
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

/** A signed chunked upload to the encrypted bucket. */
const upload = (key: string, payload: Buffer, extra: Partial<Parameters<typeof chunkedUpload>[0]> = {}): Upload =>
  chunkedUpload({ bucket: BUCKET, key, payload, ...extra });

describe('a signed aws-chunked upload, sealed rather than forwarded', () => {
  // The AWS Java SDK's default `PutObject` over plain HTTP. This bucket mode cannot
  // forward the framing — it has to seal the plaintext inside it — so the gateway
  // verifies the chunk chain with the caller's own key and seals what it verified
  // (SUP-129).
  //
  // An exact multiple of the chunk size, deliberately: a plaintext that ends mid-chunk is
  // held back by the sealing layer's own buffering anyway, so a split there would pass
  // whether or not the last byte is withheld. Whole chunks are where the hole is.
  const payload = filler(2 * CHUNK);

  it('seals the payload, not the framing, and reads it back byte for byte', async () => {
    const key = 'chunked/java-sdk.bin';
    const framed = upload(key, payload, { chunkSize: 9_000 });
    // The framed body really is longer than the payload — sealing the frames would store
    // an object with the chunk headers baked into it.
    expect(framed.body.length).toBeGreaterThan(payload.length);

    expect((await put(framed)).status).toBe(200);

    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key }));
    expect(got.ContentLength).toBe(payload.length);
    expect(await body(got.Body)).toEqual(payload);
  });

  it('accepts an upload whose checksum arrives in a signed trailer', async () => {
    const checksummed = Buffer.from('a checksummed confidential upload');
    const response = await put(
      upload('chunked/trailer.txt', checksummed, {
        chunkSize: 8,
        trailer: { name: 'x-amz-checksum-crc32', value: crc32(checksummed) },
      }),
    );
    expect(response.status).toBe(200);

    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'chunked/trailer.txt' }));
    expect((await body(got.Body)).toString()).toBe(checksummed.toString());
  });

  it('seals nothing when the chain fails only after the last plaintext byte is out', async () => {
    // The adversarial boundary: every plaintext byte is flushed, then the failing
    // signature arrives. The gateway holds the last decoded byte back until the whole
    // chain has verified, so the sealed length is never satisfied, the backend's write
    // never completes, and no index row is written.
    const key = 'chunked/split-tampered.bin';
    const before = new Set(await backendKeys());

    const response = await putInTwoWrites(corrupt(upload(key, payload)), payload.length);
    expect(response.status).toBe(403);
    expect(errorCode(await response.text())).toBe('SignatureDoesNotMatch');

    // Nothing in the index…
    expect((await failure(s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key })))).status).toBe(404);
    // …and nothing new on the tenant's own backend either.
    expect((await backendKeys()).filter((existing) => !before.has(existing))).toHaveLength(0);
  });

  it('still seals a valid upload split at that same boundary', async () => {
    // The other half of the held-back byte: it must be released, and released in order,
    // once the chain does verify — otherwise every honest chunked upload is short by one.
    const key = 'chunked/split-valid.bin';

    const response = await putInTwoWrites(upload(key, payload), payload.length);
    expect(response.status).toBe(200);

    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key }));
    expect(await body(got.Body)).toEqual(payload);
  });

  it('seals an empty object once its single chunk verifies', async () => {
    const key = 'chunked/empty.bin';
    expect((await put(upload(key, Buffer.alloc(0)))).status).toBe(200);

    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key }));
    expect(got.ContentLength).toBe(0);
  });

  it('refuses an empty object whose single chunk does not verify', async () => {
    // Zero length is the one shape the held-back byte cannot cover: an empty object
    // seals to no ciphertext at all, so the backend's write is satisfied without the
    // stream ever being polled and the chain would never run. It is checked before
    // anything is written instead.
    const key = 'chunked/empty-tampered.bin';
    const before = new Set(await backendKeys());

    const response = await put(corruptLastSignature(upload(key, Buffer.alloc(0))));
    expect(response.status).toBe(403);
    expect(errorCode(await response.text())).toBe('SignatureDoesNotMatch');

    expect((await failure(s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key })))).status).toBe(404);
    expect((await backendKeys()).filter((existing) => !before.has(existing))).toHaveLength(0);
  });

  it('never records a part whose chain failed after its last plaintext byte', async () => {
    // The same hazard one level down: a part that sealed completely before its tail
    // failed would be recorded against a slot, and could then be named by
    // `CompleteMultipartUpload`.
    const key = 'chunked/split-part.bin';
    const created = await s3.send(new CreateMultipartUploadCommand({ Bucket: BUCKET, Key: key }));
    const uploadId = created.UploadId ?? '';

    const part = upload(key, payload, { query: { partNumber: '1', uploadId } });
    const response = await putInTwoWrites(corrupt(part), payload.length);
    expect(response.status).toBe(403);

    const completed = await failure(
      s3.send(
        new CompleteMultipartUploadCommand({
          Bucket: BUCKET,
          Key: key,
          UploadId: uploadId,
          MultipartUpload: { Parts: [{ PartNumber: 1, ETag: '"anything"' }] },
        }),
      ),
    );
    expect(completed.code).toBe('InvalidPart');
    expect((await failure(s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key })))).status).toBe(404);
  });

  it('refuses signed chunks on a presigned URL rather than sealing them', async () => {
    // A presigned signature lives in the query string and AWS roots no chunk chain in
    // it, so there is nothing to verify the frames against — and this mode will not seal
    // frames it cannot check.
    const url = await getSignedUrl(s3, new PutObjectCommand({ Bucket: BUCKET, Key: 'chunked/presigned.bin' }), {
      expiresIn: 300,
    });

    const response = await fetch(url, {
      method: 'PUT',
      headers: {
        'x-amz-content-sha256': 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD',
        'content-encoding': 'aws-chunked',
        'x-amz-decoded-content-length': '4',
      },
      body: 'body',
    });

    expect(response.status).toBe(501);
    expect(errorCode(await response.text())).toBe('NotImplemented');
  });
});
