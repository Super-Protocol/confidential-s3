/**
 * Object Lock (ADR-002): the retention store, the bucket's lock properties, and the three
 * new policy actions.
 *
 * Four things, and the shape of each is a decision the ADR argues:
 *
 * 1. **`object_retention`, one row per *locked* object.** Not a column on a per-object
 *    index, because `internal` and `external` buckets have no such index — only
 *    `external_encrypted` does (ADR-001 §5) — and giving them one so that every object
 *    could carry three nullable columns is the expensive half of Object Lock that Option B
 *    exists to avoid. Rows only while locked keeps the store proportional to what is
 *    locked rather than to what is stored.
 *
 *    The consequence is recorded in the ADR and is small: an object whose legal hold was
 *    turned on and then off loses its row, so `GET ?legal-hold` answers `404` where AWS
 *    would answer `OFF`. That is the same `404` an object that never had a hold gives, and
 *    a client that cannot tell "no hold" from "no hold any more" has lost nothing it can
 *    act on.
 *
 * 2. **`object_lock_rules`, the bucket's default retention rule.** A bucket property that
 *    lives in its own table rather than as columns on `buckets`, because `PUT ?object-lock`
 *    is an S3 verb: the gateway must be able to write it, and the gateway reads the control
 *    plane through views it holds nothing but SELECT on. Granting it UPDATE on `buckets`
 *    would widen that boundary for one mutable field. `object_lock_enabled` and
 *    `max_retention_days` stay on `buckets` because neither is settable over S3 — the flag
 *    only at creation, the ceiling only upward and only through the control plane.
 *
 * 3. **`object_lock_upload_intents`.** A multipart upload states its lock at
 *    `CreateMultipartUpload` and the object does not exist until `CompleteMultipartUpload`,
 *    so the lock has to wait somewhere; locking the key at `Create` would make the
 *    completion refuse its own upload.
 *
 *    Keyed by the **upload id**, which is the only key that cannot attach one caller's
 *    lock to another caller's bytes. Keying it by object name is the obvious shape and the
 *    wrong one: nothing clears an intent but the completion that consumes it, so one keyed
 *    by name outlives the upload that made it — a caller holding `lock_write` could create
 *    a `COMPLIANCE` upload, abort it, and leave the lock waiting for whoever completes
 *    that key next, who needs only `write` and cannot have it lifted by anyone. The
 *    gateway therefore reads the id out of its own `CreateMultipartUpload` response, and
 *    clears the intent on `AbortMultipartUpload`.
 *
 * 4. **The `action` CHECK gains `lock_read`, `lock_write`, `lock_bypass`** (ADR-002 §8).
 *    Reading a retention is not reading the object, setting one is not writing it, and
 *    bypassing a governance retention is a third thing that has to be grantable on its own
 *    — folding them into `read`/`write` would mean any writer could set a seven-year
 *    `COMPLIANCE` retention on a customer's own storage.
 *
 * Nothing here changes a bucket that does not ask for it: `object_lock_enabled` defaults
 * to false, the two lock tables start empty, and widening a CHECK constraint admits values
 * without requiring them.
 *
 * `gateway_buckets` is dropped and recreated because `CREATE OR REPLACE VIEW` cannot add
 * columns; nothing depends on it but the gateway's own connection. The exact column set
 * the gateway selects is asserted by `apps/api/test/gateway-views.spec.ts`, and mirrored
 * for the data plane's own suite in
 * `apps/gateway/tests/fixtures/control-plane-contract.sql`.
 */
class ObjectLock1773800000000 {
  name = 'ObjectLock1773800000000';

  async up(queryRunner) {
    await queryRunner.query(`
      ALTER TABLE "buckets"
        ADD COLUMN "object_lock_enabled" boolean NOT NULL DEFAULT false,
        ADD COLUMN "max_retention_days" integer
    `);
    await queryRunner.query(`
      ALTER TABLE "buckets"
        ADD CONSTRAINT "buckets_max_retention_days_positive"
        CHECK ("max_retention_days" IS NULL OR "max_retention_days" > 0)
    `);
    // A ceiling on a bucket that cannot hold a retention is a setting with no meaning, and
    // a console that offered it would be promising something.
    await queryRunner.query(`
      ALTER TABLE "buckets"
        ADD CONSTRAINT "buckets_ceiling_needs_lock"
        CHECK ("max_retention_days" IS NULL OR "object_lock_enabled")
    `);

    await queryRunner.query(`
      CREATE TABLE "object_retention" (
        -- RESTRICT, not CASCADE. A cascade would mean any member who can delete a bucket
        -- can erase every retention and legal hold in it, including a COMPLIANCE row that
        -- ADR-002 §11 promises no credential can lift. BucketsService.remove refuses while
        -- any lock is still in force and clears the expired rows itself; this constraint
        -- is the guard for the code path that forgets to.
        "bucket_id" uuid NOT NULL REFERENCES "buckets" ("id") ON DELETE RESTRICT,
        "object_key" text NOT NULL,
        "mode" text CHECK ("mode" IN ('GOVERNANCE', 'COMPLIANCE')),
        "retain_until" timestamptz,
        "legal_hold" boolean NOT NULL DEFAULT false,
        "created_at" timestamptz NOT NULL DEFAULT now(),
        "updated_at" timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY ("bucket_id", "object_key"),
        -- A retention is a mode and a date together, or neither: a mode with no deadline
        -- is not a retention, and a deadline with no mode does not say who may lift it.
        CONSTRAINT "object_retention_mode_with_date"
          CHECK (("mode" IS NULL) = ("retain_until" IS NULL)),
        -- Rows exist only while the object is locked, so a row recording nothing is a bug
        -- rather than a state.
        CONSTRAINT "object_retention_not_empty"
          CHECK ("mode" IS NOT NULL OR "legal_hold")
      )
    `);

    await queryRunner.query(`
      CREATE TABLE "object_lock_rules" (
        "bucket_id" uuid PRIMARY KEY REFERENCES "buckets" ("id") ON DELETE CASCADE,
        "mode" text NOT NULL CHECK ("mode" IN ('GOVERNANCE', 'COMPLIANCE')),
        "days" integer CHECK ("days" > 0),
        "years" integer CHECK ("years" > 0),
        "updated_at" timestamptz NOT NULL DEFAULT now(),
        -- AWS's rule: Days and Years are mutually exclusive, and one is required.
        CONSTRAINT "object_lock_rules_days_xor_years"
          CHECK (("days" IS NULL) <> ("years" IS NULL))
      )
    `);

    await queryRunner.query(`
      CREATE TABLE "object_lock_upload_intents" (
        -- The client-visible upload id: the gateway's own for an encrypted bucket, the
        -- backend's for a plaintext one, so text rather than uuid.
        "upload_id" text NOT NULL,
        "bucket_id" uuid NOT NULL REFERENCES "buckets" ("id") ON DELETE CASCADE,
        "object_key" text NOT NULL,
        "mode" text CHECK ("mode" IN ('GOVERNANCE', 'COMPLIANCE')),
        "retain_until" timestamptz,
        "legal_hold" boolean NOT NULL DEFAULT false,
        "created_at" timestamptz NOT NULL DEFAULT now(),
        -- Keyed by bucket as well as id. On an external bucket the tenant owns the
        -- backend and so the ids it mints: an id unique only within that backend must not
        -- be able to collide with one from another bucket. The gateway inserts without an
        -- ON CONFLICT clause, so a collision inside one bucket is raised rather than
        -- overwriting an intent that is still waiting for its completion.
        PRIMARY KEY ("bucket_id", "upload_id"),
        CONSTRAINT "object_lock_upload_intents_mode_with_date"
          CHECK (("mode" IS NULL) = ("retain_until" IS NULL))
      )
    `);

    await queryRunner.query(`
      ALTER TABLE "service_account_grants" DROP CONSTRAINT "grants_actions_known"
    `);
    await queryRunner.query(`
      ALTER TABLE "service_account_grants" ADD CONSTRAINT "grants_actions_known" CHECK (
        "actions" <@ ARRAY[
          'read', 'write', 'delete', 'list', 'lock_read', 'lock_write', 'lock_bypass'
        ]::text[]
        AND array_length("actions", 1) >= 1
      )
    `);

    await this.recreateGatewayBuckets(queryRunner, true);
  }

  async down(queryRunner) {
    await this.recreateGatewayBuckets(queryRunner, false);

    await queryRunner.query(`
      ALTER TABLE "service_account_grants" DROP CONSTRAINT "grants_actions_known"
    `);
    // Any grant carrying a lock action has to go before the narrower CHECK can hold again.
    await queryRunner.query(`
      UPDATE "service_account_grants"
      SET "actions" = ARRAY(
        SELECT a FROM unnest("actions") AS a
        WHERE a IN ('read', 'write', 'delete', 'list')
      )
      WHERE NOT ("actions" <@ ARRAY['read', 'write', 'delete', 'list']::text[])
    `);
    await queryRunner.query(`
      DELETE FROM "service_account_grants" WHERE array_length("actions", 1) IS NULL
    `);
    await queryRunner.query(`
      ALTER TABLE "service_account_grants" ADD CONSTRAINT "grants_actions_known" CHECK (
        "actions" <@ ARRAY['read', 'write', 'delete', 'list']::text[]
        AND array_length("actions", 1) >= 1
      )
    `);

    await queryRunner.query(`DROP TABLE IF EXISTS "object_lock_upload_intents"`);
    await queryRunner.query(`DROP TABLE IF EXISTS "object_lock_rules"`);
    await queryRunner.query(`DROP TABLE IF EXISTS "object_retention"`);

    await queryRunner.query(`
      ALTER TABLE "buckets"
        DROP CONSTRAINT IF EXISTS "buckets_ceiling_needs_lock",
        DROP CONSTRAINT IF EXISTS "buckets_max_retention_days_positive",
        DROP COLUMN IF EXISTS "max_retention_days",
        DROP COLUMN IF EXISTS "object_lock_enabled"
    `);
  }

  /**
   * The gateway's bucket view, with or without the Object Lock columns.
   *
   * The default retention rule is deliberately **not** in it. It is mutable through
   * `PUT ?object-lock`, and the gateway caches this view for the control-plane TTL — so a
   * rule set by one request would be invisible to the `GET` after it. The gateway reads it
   * from `object_lock_rules` directly, uncached, like everything else it writes.
   */
  async recreateGatewayBuckets(queryRunner, withLock) {
    const lockColumns = withLock
      ? `,
        b."object_lock_enabled"   AS "object_lock_enabled",
        b."max_retention_days"    AS "max_retention_days"`
      : '';

    await queryRunner.query(`DROP VIEW IF EXISTS "gateway_buckets"`);
    await queryRunner.query(`
      CREATE VIEW "gateway_buckets" AS
      SELECT
        b."id"::text              AS "id",
        b."workspace_id"::text    AS "workspace_id",
        b."name"                  AS "name",
        b."mode"                  AS "mode",
        b."back_storage_id"::text AS "back_storage_id",
        b."backend_bucket"        AS "backend_bucket",
        b."wrapped_kek"           AS "wrapped_kek",
        b."created_at"            AS "created_at",
        bs."endpoint"             AS "endpoint",
        bs."region"               AS "region",
        bs."force_path_style"     AS "force_path_style",
        bs."access_key_id_enc"    AS "access_key_id_enc",
        bs."secret_access_key_enc" AS "secret_access_key_enc"${lockColumns}
      FROM "buckets" b
      LEFT JOIN "back_storages" bs ON bs."id" = b."back_storage_id"
    `);
  }
}

module.exports = { ObjectLock1773800000000 };
