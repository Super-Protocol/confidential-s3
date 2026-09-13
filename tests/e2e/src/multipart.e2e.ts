/**
 * Multipart upload end to end (ADR-001 §6).
 *
 * Multipart is where a proxy usually breaks: every part is a separate signed request
 * carrying `uploadId` and `partNumber` as query parameters, the parts need an exact
 * `Content-Length` on the wire, and the completion request replays ETags the backend
 * issued. Nothing is buffered by the gateway, so this also exercises streaming.
 *
 * Run against every served bucket mode: an upload id is issued by the backend and
 * replayed to it, so a routing mistake shows up here before anywhere else.
 */

import {
  AbortMultipartUploadCommand,
  CompleteMultipartUploadCommand,
  CreateMultipartUploadCommand,
  GetObjectCommand,
  ListPartsCommand,
  UploadPartCommand,
} from '@aws-sdk/client-s3';
import { ACCOUNTS, body, clientFor, filler, SERVED_BUCKETS } from './harness';

const s3 = clientFor(ACCOUNTS.full);
/** S3 requires every part but the last to be at least 5 MiB. */
const PART_SIZE = 5 * 1024 * 1024;

describe.each(SERVED_BUCKETS)('multipart upload to a $mode bucket', ({ bucket: BUCKET }) => {
  it('uploads in parts, completes, and reads the whole object back', async () => {
    const key = 'multipart/large.bin';
    const first = filler(PART_SIZE);
    const second = filler(1024);

    const created = await s3.send(
      new CreateMultipartUploadCommand({ Bucket: BUCKET, Key: key, ContentType: 'application/octet-stream' }),
    );
    const uploadId = created.UploadId;
    expect(uploadId).toBeTruthy();

    const parts = [];
    for (const [index, chunk] of [first, second].entries()) {
      const uploaded = await s3.send(
        new UploadPartCommand({
          Bucket: BUCKET,
          Key: key,
          UploadId: uploadId,
          PartNumber: index + 1,
          Body: chunk,
        }),
      );
      expect(uploaded.ETag).toBeTruthy();
      parts.push({ ETag: uploaded.ETag, PartNumber: index + 1 });
    }

    const listed = await s3.send(new ListPartsCommand({ Bucket: BUCKET, Key: key, UploadId: uploadId }));
    expect(listed.Parts?.length).toBe(2);

    await s3.send(
      new CompleteMultipartUploadCommand({
        Bucket: BUCKET,
        Key: key,
        UploadId: uploadId,
        MultipartUpload: { Parts: parts },
      }),
    );

    const got = await s3.send(new GetObjectCommand({ Bucket: BUCKET, Key: key }));
    expect(got.ContentLength).toBe(PART_SIZE + second.length);
    expect(await body(got.Body)).toEqual(Buffer.concat([first, second]));
  });

  it('aborts an upload in progress', async () => {
    const key = 'multipart/abandoned.bin';
    const created = await s3.send(new CreateMultipartUploadCommand({ Bucket: BUCKET, Key: key }));

    await s3.send(
      new UploadPartCommand({
        Bucket: BUCKET,
        Key: key,
        UploadId: created.UploadId,
        PartNumber: 1,
        Body: filler(PART_SIZE),
      }),
    );

    await expect(
      s3.send(new AbortMultipartUploadCommand({ Bucket: BUCKET, Key: key, UploadId: created.UploadId })),
    ).resolves.toBeDefined();
  });
});
