/**
 * Signed `aws-chunked` uploads — `x-amz-content-sha256: STREAMING-AWS4-HMAC-SHA256-PAYLOAD`
 * (SUP-125).
 *
 * This is the default `PutObject` mode of the AWS Java SDK, and of some Go
 * configurations, whenever the endpoint is plain HTTP — which is how a client reaches a
 * gateway that has TLS terminated in front of it. The body arrives framed, with every
 * chunk signed under a chain rooted in the caller's own seed signature, so the gateway
 * cannot forward it after re-signing: it terminates the framing, verifies the chain and
 * passes the payload on.
 *
 * No JavaScript SDK produces this mode — the JS SDK only ever sends a full payload hash
 * or the *unsigned* streaming variant — so the client side is written out here from the
 * AWS specification. That is the point: what is being pinned is the wire format a Java
 * client puts on the wire, not what one SDK and this gateway happen to agree on.
 */

import { createHash, createHmac } from 'node:crypto';
import {
  CompleteMultipartUploadCommand,
  CreateMultipartUploadCommand,
  GetObjectCommand,
  PutObjectCommand,
} from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import {
  ACCOUNTS,
  body,
  clientFor,
  credentialsFor,
  engineClient,
  failure,
  filler,
  gatewayEndpoint,
  REGION,
  SEED,
} from './harness';

const s3 = clientFor(ACCOUNTS.full);
const engine = engineClient();
const BUCKET = 'photos';

const sha256 = (data: Buffer | string): string => createHash('sha256').update(data).digest('hex');
const hmac = (key: Buffer | string, data: string): Buffer => createHmac('sha256', key).update(data).digest();

/** `AWS4` + secret → date → region → service → `aws4_request`, as SigV4 defines it. */
function signingKey(secret: string, date: string): Buffer {
  return hmac(hmac(hmac(hmac(`AWS4${secret}`, date), REGION), 's3'), 'aws4_request');
}

/** `20260912T120000Z` — the timestamp form every string-to-sign repeats. */
function amzDate(): string {
  return `${new Date().toISOString().replace(/[-:]/g, '').split('.')[0]}Z`;
}

type Upload = { url: string; headers: Record<string, string>; body: Buffer };

type UploadRequest = {
  key: string;
  payload: Buffer;
  chunkSize: number;
  /** A trailing checksum, sent after the last chunk and signed with it. */
  trailer?: { name: string; value: string };
  /** Query parameters, for the one operation that has them: `UploadPart`. */
  query?: Record<string, string>;
};

/**
 * Build a signed aws-chunked `PutObject`: the headers a Java SDK would send, and the
 * framed body whose chunk signatures chain from their signature.
 */
function chunkedUpload({ key, payload, chunkSize, trailer, query }: UploadRequest): Upload {
  const { accessKeyId, secretAccessKey } = credentialsFor(ACCOUNTS.full);
  const endpoint = new URL(gatewayEndpoint());
  const timestamp = amzDate();
  const date = timestamp.slice(0, 8);
  const scope = `${date}/${REGION}/s3/aws4_request`;
  const path = `/${BUCKET}/${key}`;
  const contentSha256 = trailer ? 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER' : 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD';

  // The headers the seed signature covers. `content-length` is deliberately not among
  // them: it describes the framed body, whose length the client only knows afterwards,
  // and no SDK signs it for a chunked upload either.
  const signed: Record<string, string> = {
    'content-encoding': 'aws-chunked',
    host: endpoint.host,
    'x-amz-content-sha256': contentSha256,
    'x-amz-date': timestamp,
    'x-amz-decoded-content-length': String(payload.length),
    ...(trailer ? { 'x-amz-trailer': trailer.name } : {}),
  };
  const signedHeaders = Object.keys(signed).sort();
  const canonicalHeaders = signedHeaders.map((name) => `${name}:${signed[name].trim()}\n`).join('');
  // The canonical query string is sorted, which is the form the gateway compares against.
  const search = Object.entries(query ?? {})
    .map(([name, value]) => `${name}=${value}`)
    .sort()
    .join('&');
  const canonicalRequest = ['PUT', path, search, canonicalHeaders, signedHeaders.join(';'), contentSha256].join('\n');

  const key4 = signingKey(secretAccessKey, date);
  const seed = hmac(key4, ['AWS4-HMAC-SHA256', timestamp, scope, sha256(canonicalRequest)].join('\n')).toString('hex');

  // The chain: each chunk's signature covers the previous signature and the hash of the
  // chunk's own data.
  let previous = seed;
  const chunk = (data: Buffer): Buffer => {
    const signature = hmac(
      key4,
      ['AWS4-HMAC-SHA256-PAYLOAD', timestamp, scope, previous, sha256(''), sha256(data)].join('\n'),
    ).toString('hex');
    previous = signature;
    return Buffer.concat([
      Buffer.from(`${data.length.toString(16)};chunk-signature=${signature}\r\n`),
      data,
      Buffer.from('\r\n'),
    ]);
  };

  const frames: Buffer[] = [];
  for (let at = 0; at < payload.length; at += chunkSize) {
    frames.push(chunk(payload.subarray(at, at + chunkSize)));
  }
  frames.push(chunk(Buffer.alloc(0)));

  if (trailer) {
    const canonical = `${trailer.name}:${trailer.value}\n`;
    const signature = hmac(
      key4,
      ['AWS4-HMAC-SHA256-TRAILER', timestamp, scope, previous, sha256(canonical)].join('\n'),
    ).toString('hex');
    frames.push(Buffer.from(`${trailer.name}:${trailer.value}\r\nx-amz-trailer-signature:${signature}\r\n\r\n`));
  }

  const framed = Buffer.concat(frames);
  return {
    url: `${gatewayEndpoint()}${path}${search ? `?${search}` : ''}`,
    // `host` is set by the runtime from the URL, and is signed above under that value.
    headers: {
      ...Object.fromEntries(Object.entries(signed).filter(([name]) => name !== 'host')),
      authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, SignedHeaders=${signedHeaders.join(';')}, Signature=${seed}`,
    },
    body: framed,
  };
}

function put(upload: Upload): Promise<Response> {
  return fetch(upload.url, { method: 'PUT', headers: upload.headers, body: upload.body });
}

/**
 * The same upload, but in two writes with a pause between them — the first ending on the
 * last payload byte, the second carrying the framing that verifies it.
 *
 * The peer chooses where its writes land, and on a plain-HTTP hop so does anything in the
 * middle. If the gateway forwarded that last byte, a backend would hold a complete body —
 * and would commit the object — while the signature that rejects it was still in flight.
 */
function putInTwoWrites(upload: Upload, payloadLength: number): Promise<Response> {
  // `<header>\r\n<payload>\r\n0;chunk-signature=…`: the boundary is the byte after the
  // payload, i.e. the CRLF closing its chunk.
  const boundary = upload.body.indexOf('\r\n') + 2 + payloadLength;
  const head = upload.body.subarray(0, boundary);
  const tail = upload.body.subarray(boundary);

  const body = new ReadableStream<Uint8Array>({
    async start(controller) {
      controller.enqueue(head);
      await new Promise((resolve) => setTimeout(resolve, 150));
      controller.enqueue(tail);
      controller.close();
    },
  });

  return fetch(upload.url, {
    method: 'PUT',
    headers: upload.headers,
    body,
    // Node needs to be told the request body streams while the response is awaited.
    duplex: 'half',
  } as RequestInit);
}

/** The error code out of an S3 `<Error>` document. */
function errorCode(document: string): string {
  return document.split('<Code>')[1]?.split('</Code>')[0] ?? '';
}

/** CRC32 of `data`, base64 — what an SDK puts in a flexible-checksum trailer. */
function crc32(data: Buffer): string {
  let crc = 0xffffffff;
  for (const byte of data) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
    }
  }
  const value = (crc ^ 0xffffffff) >>> 0;
  return Buffer.from([value >>> 24, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff]).toString('base64');
}

describe('signed aws-chunked uploads', () => {
  it('stores the payload, not the framing, and tells the engine its real length', async () => {
    // Several chunks, and a size that is not a multiple of the chunk size.
    const payload = filler(9_000);
    const upload = chunkedUpload({ key: 'chunked/java-sdk.bin', payload, chunkSize: 4_096 });
    // The framed body really is longer than the payload — this difference is what made
    // forwarding it verbatim wrong.
    expect(upload.body.length).toBeGreaterThan(payload.length);

    const response = await put(upload);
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
      chunkedUpload({
        key: 'chunked/trailer.txt',
        payload,
        chunkSize: 8,
        trailer: { name: 'x-amz-checksum-crc32', value: crc32(payload) },
      }),
    );
    expect(response.status).toBe(200);

    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'chunked/trailer.txt' }));
    expect((await body(got.Body)).toString()).toBe(payload.toString());
  });

  it('stores an empty object sent as a single final chunk', async () => {
    const response = await put(chunkedUpload({ key: 'chunked/empty.bin', payload: Buffer.alloc(0), chunkSize: 1_024 }));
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
    const response = await put(chunkedUpload({ key, payload, chunkSize: 2_048, query: { partNumber: '1', uploadId } }));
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

  it('refuses a body whose chunk chain does not verify, and stores nothing', async () => {
    const payload = filler(2_048);
    const upload = chunkedUpload({ key: 'chunked/tampered.bin', payload, chunkSize: 512 });
    // One payload byte, flipped after signing: a middlebox rewriting the stream, or a
    // client that got its own chunking wrong.
    const firstChunkData = upload.body.indexOf('\r\n') + 2;
    upload.body[firstChunkData] ^= 0x40;

    const response = await put(upload);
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
    const upload = chunkedUpload({ key, payload, chunkSize: payload.length });
    const firstPayloadByte = upload.body.indexOf('\r\n') + 2;
    upload.body[firstPayloadByte] ^= 0x40;

    const response = await putInTwoWrites(upload, payload.length);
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

    const response = await putInTwoWrites(chunkedUpload({ key, payload, chunkSize: payload.length }), payload.length);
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
