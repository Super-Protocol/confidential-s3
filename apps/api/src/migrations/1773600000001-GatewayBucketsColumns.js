/**
 * `gateway_buckets` was missing two columns the gateway reads.
 *
 * `gateway-store`'s `load_bucket` / `load_workspace_buckets` select `back_storage_id`
 * and `created_at` alongside the rest; the view shipped without either, so every bucket
 * resolution against a real control-plane database failed with `column
 * "back_storage_id" does not exist` — an S3 503 for any request at all.
 *
 * It went unnoticed because the data plane's own suite seeds
 * `apps/gateway/tests/fixtures/control-plane-contract.sql`, a standalone copy of the
 * interface that does have both columns, rather than this schema. The console's
 * end-to-end suite is the first thing to run the two halves against one database, and
 * it found this on its first request. `gateway-views.spec.ts` now asserts the gateway's
 * exact select lists so the two cannot drift apart again silently.
 *
 * `CREATE OR REPLACE` cannot add columns to an existing view, so the view is dropped
 * and recreated; nothing depends on it but the gateway's own connection.
 */
class GatewayBucketsColumns1773600000001 {
  name = 'GatewayBucketsColumns1773600000001';

  async up(queryRunner) {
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
        bs."secret_access_key_enc" AS "secret_access_key_enc"
      FROM "buckets" b
      LEFT JOIN "back_storages" bs ON bs."id" = b."back_storage_id"
    `);
  }

  async down(queryRunner) {
    await queryRunner.query(`DROP VIEW IF EXISTS "gateway_buckets"`);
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
  }
}

module.exports = { GatewayBucketsColumns1773600000001 };
