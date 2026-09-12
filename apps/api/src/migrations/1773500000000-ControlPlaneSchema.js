/**
 * The control-plane schema of ADR-001 §7, plus the encrypted-object index of §5.
 *
 * Written as SQL rather than generated from the entities: the gateway reads three of
 * these views directly (docs/contracts/control-plane-state.md), so the constraints are
 * part of a cross-component contract and belong where both sides can read them.
 */
class ControlPlaneSchema1773500000000 {
  name = 'ControlPlaneSchema1773500000000';

  async up(queryRunner) {
    await queryRunner.query(`
      CREATE TABLE "workspaces" (
        "id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        "name" text NOT NULL,
        "slug" text NOT NULL UNIQUE,
        "created_at" timestamptz NOT NULL DEFAULT now(),
        "updated_at" timestamptz NOT NULL DEFAULT now()
      )
    `);

    // Login is by email alone — there is no workspace picker on the sign-in form — so
    // the address has to be unique across the deployment, not just within a workspace.
    await queryRunner.query(`
      CREATE TABLE "users" (
        "id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        "workspace_id" uuid NOT NULL REFERENCES "workspaces" ("id") ON DELETE CASCADE,
        "email" text NOT NULL,
        "password_hash" text,
        "role" text NOT NULL CHECK ("role" IN ('admin', 'user')),
        "status" text NOT NULL DEFAULT 'invited'
          CHECK ("status" IN ('invited', 'active', 'disabled')),
        "bootstrap_token_hash" text,
        "bootstrap_token_expires_at" timestamptz,
        "created_at" timestamptz NOT NULL DEFAULT now(),
        "updated_at" timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT "users_active_has_password"
          CHECK ("status" <> 'active' OR "password_hash" IS NOT NULL)
      )
    `);
    await queryRunner.query(`CREATE UNIQUE INDEX "users_email_uq" ON "users" (lower("email"))`);
    await queryRunner.query(`CREATE INDEX "users_workspace_idx" ON "users" ("workspace_id")`);

    // Credentials are ciphertext under the app master key and never leave this table in
    // the clear: no endpoint returns them, and the gateway reads them through a view.
    await queryRunner.query(`
      CREATE TABLE "back_storages" (
        "id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        "workspace_id" uuid NOT NULL REFERENCES "workspaces" ("id") ON DELETE CASCADE,
        "name" text NOT NULL,
        "endpoint" text NOT NULL,
        "region" text NOT NULL DEFAULT 'us-east-1',
        "force_path_style" boolean NOT NULL DEFAULT true,
        "access_key_id_enc" text NOT NULL,
        "secret_access_key_enc" text NOT NULL,
        "created_by" uuid REFERENCES "users" ("id") ON DELETE SET NULL,
        "created_at" timestamptz NOT NULL DEFAULT now(),
        "updated_at" timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT "back_storages_name_uq" UNIQUE ("workspace_id", "name")
      )
    `);

    // An S3 client addresses a bucket by name with no tenant context in the request, so
    // the name is unique across the deployment and not per workspace. ON DELETE RESTRICT
    // on the backend: unregistering a storage that still has buckets would strand them.
    await queryRunner.query(`
      CREATE TABLE "buckets" (
        "id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        "workspace_id" uuid NOT NULL REFERENCES "workspaces" ("id") ON DELETE CASCADE,
        "name" text NOT NULL UNIQUE,
        "mode" text NOT NULL CHECK ("mode" IN ('internal', 'external', 'external_encrypted')),
        "back_storage_id" uuid REFERENCES "back_storages" ("id") ON DELETE RESTRICT,
        "backend_bucket" text,
        "wrapped_kek" text,
        "created_by" uuid REFERENCES "users" ("id") ON DELETE SET NULL,
        "created_at" timestamptz NOT NULL DEFAULT now(),
        "updated_at" timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT "buckets_internal_has_no_backend" CHECK (
          "mode" <> 'internal'
          OR ("back_storage_id" IS NULL AND "backend_bucket" IS NULL AND "wrapped_kek" IS NULL)
        ),
        CONSTRAINT "buckets_external_has_backend" CHECK (
          "mode" = 'internal'
          OR ("back_storage_id" IS NOT NULL AND "backend_bucket" IS NOT NULL)
        ),
        CONSTRAINT "buckets_encrypted_has_kek" CHECK (
          "mode" <> 'external_encrypted' OR "wrapped_kek" IS NOT NULL
        ),
        CONSTRAINT "buckets_plain_has_no_kek" CHECK (
          "mode" = 'external_encrypted' OR "wrapped_kek" IS NULL
        )
      )
    `);
    await queryRunner.query(`CREATE INDEX "buckets_workspace_idx" ON "buckets" ("workspace_id")`);

    // `salt` is the per-SA secret the client's secret_key is derived from (ADR-001 §2).
    // Rotating a key is an UPDATE of this column — the old secret stops verifying at once.
    await queryRunner.query(`
      CREATE TABLE "service_accounts" (
        "id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        "workspace_id" uuid NOT NULL REFERENCES "workspaces" ("id") ON DELETE CASCADE,
        "name" text NOT NULL,
        "description" text,
        "salt" text NOT NULL,
        "enabled" boolean NOT NULL DEFAULT true,
        "key_issued_at" timestamptz NOT NULL DEFAULT now(),
        "created_by" uuid REFERENCES "users" ("id") ON DELETE SET NULL,
        "created_at" timestamptz NOT NULL DEFAULT now(),
        "updated_at" timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT "service_accounts_name_uq" UNIQUE ("workspace_id", "name")
      )
    `);

    await queryRunner.query(`
      CREATE TABLE "service_account_grants" (
        "id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        "service_account_id" uuid NOT NULL
          REFERENCES "service_accounts" ("id") ON DELETE CASCADE,
        "bucket_id" uuid NOT NULL REFERENCES "buckets" ("id") ON DELETE CASCADE,
        "actions" text[] NOT NULL,
        "created_at" timestamptz NOT NULL DEFAULT now(),
        "updated_at" timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT "grants_sa_bucket_uq" UNIQUE ("service_account_id", "bucket_id"),
        CONSTRAINT "grants_actions_known" CHECK (
          "actions" <@ ARRAY['read', 'write', 'delete', 'list']::text[]
          AND array_length("actions", 1) >= 1
        )
      )
    `);

    // Confinement binds to the service account, not the bucket (ADR-001 §8) — hence the
    // UNIQUE on service_account_id. No row at all is the documented default: unconfined.
    await queryRunner.query(`
      CREATE TABLE "confinement_policies" (
        "id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        "service_account_id" uuid NOT NULL UNIQUE
          REFERENCES "service_accounts" ("id") ON DELETE CASCADE,
        "mode" text NOT NULL CHECK ("mode" IN ('simple', 'advanced')),
        "conditions" jsonb,
        "rego" text,
        "created_at" timestamptz NOT NULL DEFAULT now(),
        "updated_at" timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT "confinement_simple_has_conditions" CHECK (
          "mode" <> 'simple' OR ("conditions" IS NOT NULL AND "rego" IS NULL)
        ),
        CONSTRAINT "confinement_advanced_has_rego" CHECK (
          "mode" <> 'advanced' OR ("rego" IS NOT NULL AND "conditions" IS NULL)
        )
      )
    `);

    // The object index of ADR-001 §5: for an external-encrypted bucket the backend holds
    // only opaque keys and ciphertext, so this table — not the backend — answers
    // ListObjectsV2. Filled in by the encryption stage; created here because it is part
    // of the schema this issue owns.
    await queryRunner.query(`
      CREATE TABLE "encrypted_objects" (
        "id" uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        "bucket_id" uuid NOT NULL REFERENCES "buckets" ("id") ON DELETE CASCADE,
        "object_key" text NOT NULL,
        "backend_key" text NOT NULL,
        "size" bigint NOT NULL,
        "content_type" text,
        "etag" text NOT NULL,
        "chunk_size" integer NOT NULL,
        "wrapped_dek" text NOT NULL,
        "user_metadata" jsonb NOT NULL DEFAULT '{}'::jsonb,
        "created_at" timestamptz NOT NULL DEFAULT now(),
        "updated_at" timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT "encrypted_objects_key_uq" UNIQUE ("bucket_id", "object_key"),
        CONSTRAINT "encrypted_objects_backend_key_uq" UNIQUE ("bucket_id", "backend_key")
      )
    `);
    // text_pattern_ops so prefix listing uses the index whatever the database collation.
    await queryRunner.query(`
      CREATE INDEX "encrypted_objects_prefix_idx"
      ON "encrypted_objects" ("bucket_id", "object_key" text_pattern_ops)
    `);

    await this.createGatewayViews(queryRunner);
    await this.createChangeNotifications(queryRunner);
  }

  /**
   * The gateway's read interface. It holds SELECT on these three views and on nothing
   * else, so a compromised data plane cannot read a password hash, and the shape the
   * data plane depends on is decoupled from how the tables happen to be laid out.
   */
  async createGatewayViews(queryRunner) {
    await queryRunner.query(`
      CREATE VIEW "gateway_service_accounts" AS
      SELECT
        sa."id"::text          AS "id",
        sa."workspace_id"::text AS "workspace_id",
        sa."salt"              AS "salt",
        sa."enabled"           AS "enabled",
        cp."mode"              AS "confinement_mode",
        cp."rego"              AS "confinement_rego"
      FROM "service_accounts" sa
      LEFT JOIN "confinement_policies" cp ON cp."service_account_id" = sa."id"
    `);

    await queryRunner.query(`
      CREATE VIEW "gateway_buckets" AS
      SELECT
        b."id"::text           AS "id",
        b."workspace_id"::text AS "workspace_id",
        b."name"               AS "name",
        b."mode"               AS "mode",
        b."backend_bucket"     AS "backend_bucket",
        b."wrapped_kek"        AS "wrapped_kek",
        bs."endpoint"          AS "endpoint",
        bs."region"            AS "region",
        bs."force_path_style"  AS "force_path_style",
        bs."access_key_id_enc" AS "access_key_id_enc",
        bs."secret_access_key_enc" AS "secret_access_key_enc"
      FROM "buckets" b
      LEFT JOIN "back_storages" bs ON bs."id" = b."back_storage_id"
    `);

    // One row per (service account, bucket, action), in exactly the shape
    // contracts/policy/rule.schema.json describes and gateway-policy deserializes.
    //
    // `**`, not `*`: the model matches with `/` as a glob delimiter, so `/s3/<id>/*`
    // would cover `a.jpg` and silently miss `nested/a.jpg`. Mirrors
    // `bucketGrantObject` in contracts/src/policy.ts.
    //
    // A disabled service account produces no rules, so disabling one revokes access
    // through the same path a deletion would, with no second mechanism to keep in step.
    // Advanced-mode conditions stay NULL: a tenant's own Rego is evaluated as its own
    // model, not folded into the built-in one.
    await queryRunner.query(`
      CREATE VIEW "gateway_policy_rules" AS
      SELECT
        sa."id"::text AS "subject",
        '/s3/' || b."id"::text || '/**' AS "object",
        g_action AS "action",
        'allow' AS "effect",
        CASE WHEN cp."mode" = 'simple' THEN cp."conditions" ELSE NULL END AS "conditions"
      FROM "service_account_grants" g
      JOIN "service_accounts" sa
        ON sa."id" = g."service_account_id" AND sa."enabled"
      JOIN "buckets" b ON b."id" = g."bucket_id"
      LEFT JOIN "confinement_policies" cp ON cp."service_account_id" = sa."id"
      CROSS JOIN LATERAL unnest(g."actions") AS g_action
    `);
  }

  /**
   * Cache invalidation for the gateway, on Postgres' own LISTEN/NOTIFY rather than a
   * Redis mirror — see docs/contracts/control-plane-state.md for why.
   *
   * The payload is deliberately tiny (entity + id): a notification is a hint to drop a
   * cache entry, never a carrier of state, and Postgres caps a payload at 8000 bytes.
   */
  async createChangeNotifications(queryRunner) {
    await queryRunner.query(`
      CREATE FUNCTION "control_plane_notify"() RETURNS trigger AS $$
      DECLARE
        changed_id text;
      BEGIN
        changed_id := COALESCE(NEW."id", OLD."id")::text;
        PERFORM pg_notify(
          'control_plane_changed',
          json_build_object('entity', TG_TABLE_NAME, 'id', changed_id)::text
        );
        RETURN NULL;
      END;
      $$ LANGUAGE plpgsql
    `);

    for (const table of [
      'service_accounts',
      'service_account_grants',
      'confinement_policies',
      'buckets',
      'back_storages',
    ]) {
      await queryRunner.query(`
        CREATE TRIGGER "${table}_notify"
        AFTER INSERT OR UPDATE OR DELETE ON "${table}"
        FOR EACH ROW EXECUTE FUNCTION "control_plane_notify"()
      `);
    }
  }

  async down(queryRunner) {
    for (const table of [
      'back_storages',
      'buckets',
      'confinement_policies',
      'service_account_grants',
      'service_accounts',
    ]) {
      await queryRunner.query(`DROP TRIGGER IF EXISTS "${table}_notify" ON "${table}"`);
    }
    await queryRunner.query(`DROP FUNCTION IF EXISTS "control_plane_notify"()`);

    await queryRunner.query(`DROP VIEW IF EXISTS "gateway_policy_rules"`);
    await queryRunner.query(`DROP VIEW IF EXISTS "gateway_buckets"`);
    await queryRunner.query(`DROP VIEW IF EXISTS "gateway_service_accounts"`);

    await queryRunner.query(`DROP TABLE IF EXISTS "encrypted_objects"`);
    await queryRunner.query(`DROP TABLE IF EXISTS "confinement_policies"`);
    await queryRunner.query(`DROP TABLE IF EXISTS "service_account_grants"`);
    await queryRunner.query(`DROP TABLE IF EXISTS "service_accounts"`);
    await queryRunner.query(`DROP TABLE IF EXISTS "buckets"`);
    await queryRunner.query(`DROP TABLE IF EXISTS "back_storages"`);
    await queryRunner.query(`DROP TABLE IF EXISTS "users"`);
    await queryRunner.query(`DROP TABLE IF EXISTS "workspaces"`);
  }
}

module.exports = { ControlPlaneSchema1773500000000 };
