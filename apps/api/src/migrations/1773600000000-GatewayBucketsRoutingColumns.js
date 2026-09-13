/**
 * `gateway_buckets` was missing two of the columns the gateway selects.
 *
 * The view shipped without `created_at` and `back_storage_id`, while
 * `gateway-store`'s bucket query has always asked for both — `created_at` is what
 * `ListBuckets` renders as `<CreationDate>`, and the SDKs will not parse a listing
 * without it. The two landed in parallel stage-2 branches and the gap only shows against
 * the real views: the standalone contract fixture the gateway's own tests run on
 * (`apps/gateway/tests/fixtures/control-plane-contract.sql`) had them all along.
 *
 * `CREATE OR REPLACE VIEW` can append columns but not reorder or drop them, so the two
 * go on the end. `apps/api/test/gateway-views.spec.ts` now asserts the full column set
 * against that fixture, which is what stops this drifting again.
 */
class GatewayBucketsRoutingColumns1773600000000 {
  name = 'GatewayBucketsRoutingColumns1773600000000';

  async up(queryRunner) {
    await queryRunner.query(`
      CREATE OR REPLACE VIEW "gateway_buckets" AS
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
        bs."secret_access_key_enc" AS "secret_access_key_enc",
        b."back_storage_id"::text AS "back_storage_id",
        b."created_at"         AS "created_at"
      FROM "buckets" b
      LEFT JOIN "back_storages" bs ON bs."id" = b."back_storage_id"
    `);
  }

  async down(queryRunner) {
    // Back to the shape the first migration created. Dropping a column needs a full
    // recreate; CREATE OR REPLACE would refuse.
    await queryRunner.query(`DROP VIEW "gateway_buckets"`);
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

module.exports = { GatewayBucketsRoutingColumns1773600000000 };
