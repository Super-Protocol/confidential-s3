/**
 * The rest of the object index the encryption stage writes (ADR-001 §5).
 *
 * `encrypted_objects` landed with the control-plane schema, before anything filled it
 * in. Serving the mode turned up two gaps:
 *
 * 1. **The chunk map was missing.** `chunk_size` describes a single-shot `PutObject`
 *    fully, but a multipart object is a concatenation of parts whose lengths the client
 *    chose, and each part is its own run of chunks. Without the per-part lengths a range
 *    GET cannot work out which ciphertext bytes cover a plaintext offset. `parts` is that
 *    map: `[{"slot":0,"len":5242880},…]`, ordered.
 *
 *    `slot` is not the S3 part number. S3 lets a client re-upload part 3, and sealing the
 *    replacement at the same position would reuse an AES-GCM nonce under the object's
 *    key — which is fatal, not merely untidy. Every `UploadPart` is therefore handed a
 *    slot the upload has not issued before, and the index records which one each
 *    completed part was sealed in.
 *
 * 2. **An upload in flight had nowhere to live.** A multipart upload to an encrypted
 *    bucket cannot be a pass-through: the gateway holds the DEK, hands out its own upload
 *    id, and has to remember the backend's id, the slots it issued and each part's
 *    plaintext length until the client completes. Those are the two tables below, and
 *    they are transient — a completed or aborted upload leaves nothing behind.
 *
 * The gateway's role needs SELECT/INSERT/UPDATE/DELETE on all three; see
 * `docs/contracts/control-plane-state.md`.
 */
class EncryptedObjectIndex1773700000000 {
  name = 'EncryptedObjectIndex1773700000000';

  async up(queryRunner) {
    await queryRunner.query(`
      ALTER TABLE "encrypted_objects"
      ADD COLUMN "parts" jsonb NOT NULL DEFAULT '[]'::jsonb
    `);

    // The client-facing upload id *is* this row's id: the backend's own id is a detail
    // of where the bytes happen to live and never leaves the environment.
    await queryRunner.query(`
      CREATE TABLE "encrypted_uploads" (
        "id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        "bucket_id" uuid NOT NULL REFERENCES "buckets" ("id") ON DELETE CASCADE,
        "object_key" text NOT NULL,
        "backend_key" text NOT NULL,
        "backend_upload_id" text NOT NULL,
        "chunk_size" integer NOT NULL,
        "wrapped_dek" text NOT NULL,
        "content_type" text,
        "user_metadata" jsonb NOT NULL DEFAULT '{}'::jsonb,
        -- The next unissued slot. Bumped by the UPDATE that issues one, so two
        -- concurrent UploadPart calls on the same upload can never share a nonce.
        "next_slot" integer NOT NULL DEFAULT 1,
        "created_at" timestamptz NOT NULL DEFAULT now()
      )
    `);
    await queryRunner.query(`
      CREATE INDEX "encrypted_uploads_bucket_idx"
      ON "encrypted_uploads" ("bucket_id", "object_key" text_pattern_ops)
    `);

    // One row per uploaded part. Re-uploading a part number replaces the row — and with
    // it the slot — which is exactly what S3 says an overwrite does.
    await queryRunner.query(`
      CREATE TABLE "encrypted_upload_parts" (
        "upload_id" uuid NOT NULL REFERENCES "encrypted_uploads" ("id") ON DELETE CASCADE,
        "part_number" integer NOT NULL CHECK ("part_number" BETWEEN 1 AND 10000),
        "slot" integer NOT NULL,
        "plain_size" bigint NOT NULL,
        -- What the backend called the ciphertext part; replayed at completion.
        "backend_etag" text NOT NULL,
        -- What the client was told, and what it replays at completion: the MD5 of the
        -- *plaintext*, because the ciphertext's digest would tell the client nothing it
        -- could have computed.
        "etag" text NOT NULL,
        "created_at" timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY ("upload_id", "part_number")
      )
    `);
  }

  async down(queryRunner) {
    await queryRunner.query(`DROP TABLE IF EXISTS "encrypted_upload_parts"`);
    await queryRunner.query(`DROP TABLE IF EXISTS "encrypted_uploads"`);
    await queryRunner.query(`ALTER TABLE "encrypted_objects" DROP COLUMN IF EXISTS "parts"`);
  }
}

module.exports = { EncryptedObjectIndex1773700000000 };
