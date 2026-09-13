/**
 * The console's own service account.
 *
 * The console browses objects through the S3 data plane rather than around it, so it
 * needs a credential the gateway recognises — and the gateway only recognises service
 * accounts. One per workspace is created on demand by the control plane, and is marked
 * `system` so it never appears in the list a user manages: rotating or deleting the
 * console's own credential from the service-account screen would break the file browser
 * with no way to tell why.
 *
 * The gateway's three views are untouched. A system account resolves and is authorized
 * exactly like any other; the flag only decides what the control plane's own API shows.
 */
class ConsoleServiceAccount1773600000000 {
  name = 'ConsoleServiceAccount1773600000000';

  async up(queryRunner) {
    await queryRunner.query(`ALTER TABLE "service_accounts" ADD COLUMN "system" boolean NOT NULL DEFAULT false`);

    // At most one per workspace: the find-or-create below races between two console
    // requests on a fresh workspace, and the index is what makes the loser retry into
    // the winner's row instead of minting a second credential.
    await queryRunner.query(`
      CREATE UNIQUE INDEX "service_accounts_one_system_per_workspace"
        ON "service_accounts" ("workspace_id") WHERE "system"
    `);
  }

  async down(queryRunner) {
    await queryRunner.query(`DROP INDEX IF EXISTS "service_accounts_one_system_per_workspace"`);
    await queryRunner.query(`ALTER TABLE "service_accounts" DROP COLUMN "system"`);
  }
}

module.exports = { ConsoleServiceAccount1773600000000 };
