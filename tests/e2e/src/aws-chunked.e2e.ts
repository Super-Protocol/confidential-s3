/**
 * `aws-chunked` uploads through the **re-sign** data path — signed (SUP-125) and unsigned
 * (SUP-999).
 *
 * The signed form is the default `PutObject` mode of the AWS Java SDK, and of some Go
 * configurations, whenever the endpoint is plain HTTP — which is how a client reaches a
 * gateway that has TLS terminated in front of it. The body arrives framed, with every
 * chunk signed under a chain rooted in the caller's own seed signature, so the gateway
 * cannot forward it after re-signing: it terminates the framing, verifies the chain and
 * passes the payload on.
 *
 * The unsigned form is the **AWS CLI v2's default**, and the gateway did forward it —
 * which is why `aws s3 cp` failed against a real Garage until SUP-999. `cli.e2e.ts` is
 * the acceptance test for that, with the real CLI and nothing exported; what is here is
 * the framing driven directly, so the cases no CLI will produce get covered too.
 *
 * The client side lives in `./chunked-upload`, written out from the AWS specification
 * rather than borrowed from the decoder. `encrypted.e2e.ts` drives the same client
 * against the other data path, where the gateway seals the plaintext instead of
 * forwarding it.
 */

import {
  CompleteMultipartUploadCommand,
  CreateMultipartUploadCommand,
  GetObjectCommand,
  PutObjectCommand,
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
import { ACCOUNTS, body, clientFor, engineClient, failure, filler, SEED } from './harness';

const s3 = clientFor(ACCOUNTS.full);
const engine = engineClient();
const BUCKET = 'photos';

/** A signed chunked upload to this suite's bucket. */
const upload = (key: string, payload: Buffer, extra: Partial<Parameters<typeof chunkedUpload>[0]> = {}): Upload =>
  chunkedUpload({ bucket: BUCKET, key, payload, ...extra });

describe('signed aws-chunked uploads, re-signed to the backend', () => {
  it('stores the payload, not the framing, and tells the engine its real length', async () => {
    // Several chunks, and a size that is not a multiple of the chunk size.
    const payload = filler(9_000);
    const framed = upload('chunked/java-sdk.bin', payload, { chunkSize: 4_096 });
    // The framed body really is longer than the payload — this difference is what made
    // forwarding it verbatim wrong.
    expect(framed.body.length).toBeGreaterThan(payload.length);

    const response = await put(framed);
    expect(response.status).toBe(200);

    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'chunked/java-sdk.bin' }));
    expect(got.ContentLength).toBe(payload.length);
    expect(await body(got.Body)).toEqual(payload);

    // And in the engine itself: the object is the plain payload under the bucket id, with
    // no chunk headers anywhere in it.
    const stored = await engine.send(
      new GetObjectCommand({ Bucket: SEED.buckets.photos, Key: 'chunked/java-sdk.bin' }),
    );
    expect(await body(stored.Body)).toEqual(payload);
  });

  it('accepts an upload whose checksum arrives in a signed trailer', async () => {
    // What an SDK sends with flexible checksums enabled over plain HTTP.
    const payload = Buffer.from('a checksummed confidential upload');
    const response = await put(
      upload('chunked/trailer.txt', payload, {
        chunkSize: 8,
        trailer: { name: 'x-amz-checksum-crc32', value: crc32(payload) },
      }),
    );
    expect(response.status).toBe(200);

    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'chunked/trailer.txt' }));
    expect((await body(got.Body)).toString()).toBe(payload.toString());
  });

  it('stores an empty object sent as a single final chunk', async () => {
    const response = await put(upload('chunked/empty.bin', Buffer.alloc(0), { chunkSize: 1_024 }));
    expect(response.status).toBe(200);

    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'chunked/empty.bin' }));
    expect(got.ContentLength).toBe(0);
  });

  it('uploads a multipart part with signed chunks', async () => {
    // What a Java SDK's transfer manager does for a large object: every `UploadPart` is
    // its own signed chunked request, through the same re-sign path.
    const key = 'chunked/multipart.bin';
    const created = await s3.send(new CreateMultipartUploadCommand({ Bucket: BUCKET, Key: key }));
    const uploadId = created.UploadId ?? '';
    expect(uploadId).not.toBe('');

    const payload = filler(6_000);
    const response = await put(upload(key, payload, { chunkSize: 2_048, query: { partNumber: '1', uploadId } }));
    expect(response.status).toBe(200);
    const etag = response.headers.get('etag') ?? '';

    await s3.send(
      new CompleteMultipartUploadCommand({
        Bucket: BUCKET,
        Key: key,
        UploadId: uploadId,
        MultipartUpload: { Parts: [{ PartNumber: 1, ETag: etag }] },
      }),
    );

    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key }));
    expect(await body(got.Body)).toEqual(payload);
  });

  it('refuses an empty object whose single chunk does not verify, and stores nothing', async () => {
    // Zero length is the one shape the held-back byte cannot cover: the outbound body
    // has nothing to be short of, so the backend's write is satisfied without it ever
    // being polled and the chain would never run. Here that would replace the caller's
    // own object with an empty one, so it is checked before the request is forwarded.
    const key = 'chunked/empty-tampered.bin';
    await s3.send(new PutObjectCommand({ Bucket: BUCKET, Key: key, Body: filler(128) }));

    const response = await put(corruptLastSignature(upload(key, Buffer.alloc(0))));
    expect(response.status).toBe(403);
    expect(errorCode(await response.text())).toBe('SignatureDoesNotMatch');

    // The object that was already there is untouched — not replaced by an empty one.
    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key }));
    expect(got.ContentLength).toBe(128);
  });

  it('refuses a body whose chunk chain does not verify, and stores nothing', async () => {
    const payload = filler(2_048);
    const response = await put(corrupt(upload('chunked/tampered.bin', payload, { chunkSize: 512 })));
    // The caller is told about its own signature, not about the storage backend.
    expect(response.status).toBe(403);
    expect(errorCode(await response.text())).toBe('SignatureDoesNotMatch');

    const missing = await failure(s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'chunked/tampered.bin' })));
    expect(missing.status).toBe(404);
  });

  it('stores nothing when the chain fails only after the last payload byte is out', async () => {
    // The end-of-stream hole: every payload byte is flushed, then the failing signature
    // arrives. The gateway holds the last decoded byte back until the whole chain has
    // verified, so Garage never sees a complete body and never commits the object.
    const key = 'chunked/split-tampered.bin';
    const payload = filler(1_500);
    const response = await putInTwoWrites(corrupt(upload(key, payload)), payload.length);
    expect(response.status).toBe(403);
    expect(errorCode(await response.text())).toBe('SignatureDoesNotMatch');

    const missing = await failure(s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key })));
    expect(missing.status).toBe(404);
  });

  it('still stores a valid upload split at that same boundary', async () => {
    // The other half of the held-back byte: it must be released, in order, once the
    // chain does verify.
    const key = 'chunked/split-valid.bin';
    const payload = filler(1_500);

    const response = await putInTwoWrites(upload(key, payload), payload.length);
    expect(response.status).toBe(200);

    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key }));
    expect(await body(got.Body)).toEqual(payload);
  });

  it('refuses signed chunks on a presigned URL, in terms the caller can act on', async () => {
    // A presigned signature lives in the query string and AWS roots no chunk chain in
    // it, so there is nothing to verify the chunks against. Saying so beats forwarding
    // the body and returning whatever the backend makes of it.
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
    const document = await response.text();
    expect(errorCode(document)).toBe('NotImplemented');
    expect(document).toContain('STREAMING-AWS4-HMAC-SHA256-PAYLOAD');
  });
});

describe('unsigned aws-chunked uploads, decoded rather than forwarded', () => {
  /** The same upload with nothing signed over its frames: what `aws s3 cp` sends. */
  const unsignedUpload = (key: string, payload: Buffer, extra: Partial<Parameters<typeof chunkedUpload>[0]> = {}) =>
    chunkedUpload({ bucket: BUCKET, key, payload, unsigned: true, ...extra });

  it('stores the payload, not the framing, and tells the engine its real length', async () => {
    // SUP-999. The gateway used to forward the framing *and* the literal
    // `x-amz-content-sha256: STREAMING-UNSIGNED-PAYLOAD-TRAILER`, which Garage reads as a
    // hex digest — so this request came back `InvalidRequest: Invalid content sha256
    // hash` and nothing was stored.
    const payload = filler(9_000);
    const key = 'chunked/cli-default.bin';
    const framed = unsignedUpload(key, payload, {
      chunkSize: 4_096,
      trailer: { name: 'x-amz-checksum-crc32', value: crc32(payload) },
    });
    expect(framed.body.length).toBeGreaterThan(payload.length);

    const response = await put(framed);
    expect(response.status).toBe(200);

    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key }));
    expect(got.ContentLength).toBe(payload.length);
    expect(await body(got.Body)).toEqual(payload);

    // And in the engine: the plain payload, with no chunk headers anywhere in it.
    const stored = await engine.send(new GetObjectCommand({ Bucket: SEED.buckets.photos, Key: key }));
    expect(await body(stored.Body)).toEqual(payload);
  });

  it('refuses an upload whose trailing checksum describes other bytes', async () => {
    // Nothing signs an unsigned frame, so the checksum the caller volunteered is the only
    // claim there is about these bytes. Before SUP-999 the trailer was read by nobody, so
    // this upload succeeded and the client was told its bytes arrived intact.
    const key = 'chunked/cli-bad-checksum.bin';
    const payload = filler(1_500);

    const response = await put(
      unsignedUpload(key, payload, { trailer: { name: 'x-amz-checksum-crc32', value: crc32(filler(99)) } }),
    );
    expect(response.status).toBe(400);
    expect(errorCode(await response.text())).toBe('BadDigest');

    const missing = await failure(s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key })));
    expect(missing.status).toBe(404);
  });

  it('stores nothing when the checksum fails only after the last payload byte is out', async () => {
    // The end-of-stream hole, on this framing: every payload byte is flushed, then the
    // trailer that rejects them. The held-back byte is what keeps Garage from holding a
    // complete body — and committing the object — while the answer is still in flight.
    const key = 'chunked/cli-split-bad.bin';
    const payload = filler(1_500);

    const response = await putInTwoWrites(
      unsignedUpload(key, payload, { trailer: { name: 'x-amz-checksum-crc32', value: crc32(filler(99)) } }),
      payload.length,
    );
    expect(response.status).toBe(400);
    expect(errorCode(await response.text())).toBe('BadDigest');

    const missing = await failure(s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key })));
    expect(missing.status).toBe(404);
  });

  it('stores an empty object sent as a single final chunk', async () => {
    const key = 'chunked/cli-empty.bin';
    const response = await put(
      unsignedUpload(key, Buffer.alloc(0), {
        trailer: { name: 'x-amz-checksum-crc32', value: crc32(Buffer.alloc(0)) },
      }),
    );
    expect(response.status).toBe(200);

    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key }));
    expect(got.ContentLength).toBe(0);
  });
});
