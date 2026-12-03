/**
 * The *client* side of an `aws-chunked` upload, signed
 * (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`) or unsigned
 * (`STREAMING-UNSIGNED-PAYLOAD[-TRAILER]`).
 *
 * No JavaScript SDK produces the signed mode — the JS SDK only ever sends a full payload
 * hash or the unsigned streaming variant — so both are written out here from the AWS
 * specification. That is the point: what gets pinned is the wire format a real client puts
 * on the wire, not what one SDK and this gateway happen to agree on. The unsigned form is
 * what the **AWS CLI v2 sends by default**, which is what made SUP-999 a first-contact
 * bug; `cli.e2e.ts` drives the real CLI, and this builder is how the cases no CLI will
 * produce — a trailing checksum that does not match — get driven at all.
 *
 * Shared, because both data paths have to read this framing and neither may drift from
 * the other: `aws-chunked.e2e.ts` drives it at a bucket the gateway re-signs for, and
 * `encrypted.e2e.ts` at one where the gateway seals the plaintext itself.
 */

import { createHash, createHmac } from 'node:crypto';
import { ACCOUNTS, credentialsFor, gatewayEndpoint, REGION } from './harness';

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

export type Upload = { url: string; headers: Record<string, string>; body: Buffer };

export type UploadRequest = {
  bucket: string;
  key: string;
  payload: Buffer;
  /** How much payload goes in each frame. Defaults to one frame for the whole object. */
  chunkSize?: number;
  /** A trailing checksum, sent after the last chunk — signed with it unless `unsigned`. */
  trailer?: { name: string; value: string };
  /**
   * Frames with no `;chunk-signature=` extension and a trailer with no signature of its
   * own: `STREAMING-UNSIGNED-PAYLOAD[-TRAILER]`, the AWS CLI v2's default.
   */
  unsigned?: boolean;
  /** Query parameters, for the one operation that has them: `UploadPart`. */
  query?: Record<string, string>;
  /** The service account to sign as. Defaults to the one granted everything. */
  account?: { id: string; salt: string };
};

/**
 * Build a signed aws-chunked `PutObject`: the headers a Java SDK would send, and the
 * framed body whose chunk signatures chain from their signature.
 */
export function chunkedUpload({
  bucket,
  key,
  payload,
  chunkSize,
  trailer,
  unsigned,
  query,
  account,
}: UploadRequest): Upload {
  const { accessKeyId, secretAccessKey } = credentialsFor(account ?? ACCOUNTS.full);
  const endpoint = new URL(gatewayEndpoint());
  const timestamp = amzDate();
  const date = timestamp.slice(0, 8);
  const scope = `${date}/${REGION}/s3/aws4_request`;
  const path = `/${bucket}/${key}`;
  const contentSha256 = unsigned
    ? trailer
      ? 'STREAMING-UNSIGNED-PAYLOAD-TRAILER'
      : 'STREAMING-UNSIGNED-PAYLOAD'
    : trailer
      ? 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER'
      : 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD';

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
    // Unsigned framing is the same shape without the extension: nothing signs a frame,
    // so there is no chain to advance either.
    if (unsigned) {
      return Buffer.concat([Buffer.from(`${data.length.toString(16)}\r\n`), data, Buffer.from('\r\n')]);
    }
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
  const frameSize = chunkSize ?? Math.max(payload.length, 1);
  for (let at = 0; at < payload.length; at += frameSize) {
    frames.push(chunk(payload.subarray(at, at + frameSize)));
  }
  frames.push(chunk(Buffer.alloc(0)));

  if (trailer && unsigned) {
    // No chain to sign the block with: the header alone, as the AWS CLI sends it.
    frames.push(Buffer.from(`${trailer.name}:${trailer.value}\r\n\r\n`));
  } else if (trailer) {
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

/**
 * Flip one payload byte after signing — a middlebox rewriting the stream on the
 * plain-HTTP hop this mode exists for, or a client that got its own chunking wrong.
 *
 * The framing is left alone, so what fails is a chunk's signature rather than the shape
 * of its header.
 */
export function corrupt(upload: Upload): Upload {
  const firstChunkData = upload.body.indexOf('\r\n') + 2;
  upload.body[firstChunkData] ^= 0x40;
  return upload;
}

/**
 * Break the *last* chunk's signature instead of the payload, leaving the framing
 * well-formed.
 *
 * The only way to break the chain of a body that has no payload bytes: an empty object
 * is a single final chunk, so there is nothing in it to corrupt but its signature.
 */
export function corruptLastSignature(upload: Upload): Upload {
  const at = upload.body.lastIndexOf('chunk-signature=') + 'chunk-signature='.length;
  // Another hex digit, so the header still parses and what fails is the comparison
  // rather than the shape.
  upload.body[at] = upload.body[at] === 0x30 ? 0x31 : 0x30;
  return upload;
}

export function put(upload: Upload): Promise<Response> {
  return fetch(upload.url, { method: 'PUT', headers: upload.headers, body: upload.body });
}

/**
 * The same upload, but in two writes with a pause between them — the first ending on the
 * last payload byte, the second carrying the framing that verifies it.
 *
 * The peer chooses where its writes land, and on a plain-HTTP hop so does anything in the
 * middle. If the gateway released that last byte, storage would hold a complete body —
 * and would commit the object — while the signature that rejects it was still in flight.
 *
 * Only meaningful when the payload went out as a single frame, which is the default.
 */
export function putInTwoWrites(upload: Upload, payloadLength: number): Promise<Response> {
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
export function errorCode(document: string): string {
  return document.split('<Code>')[1]?.split('</Code>')[0] ?? '';
}

/** CRC32 of `data`, base64 — what an SDK puts in a flexible-checksum trailer. */
export function crc32(data: Buffer): string {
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
