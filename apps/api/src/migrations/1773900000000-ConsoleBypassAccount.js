/**
 * Room for a second system service account per workspace (ADR-002 §6, SUP-995).
 *
 * The console browses objects with a credential that deliberately does **not** hold
 * `lock_bypass` (`CONSOLE_GRANT_ACTIONS`): a key used by every listing, download and
 * upload must not be able to delete an object a `GOVERNANCE` retention is protecting.
 * Offering the bypass from the console therefore needs a second credential, minted the
 * first time an admin actually uses it — which also makes its grant row the record that
 * they did.
 *
 * `service_accounts_one_system_per_workspace` allowed exactly one, so the index is
 * re-cut on `(workspace_id, name)`. It still does the job it was added for: the
 * find-or-create races between two console requests on a fresh workspace, and the index
 * is what makes the loser read the winner's row instead of minting a second credential
 * under the same name.
 *
 * Nothing else moves. The gateway's three views do not select `system` — a system
 * account resolves and is authorized exactly like any other, and the flag only decides
 * what the control plane's own API shows.
 */
class ConsoleBypassAccount1773900000000 {
  name = 'ConsoleBypassAccount1773900000000';

  async up(queryRunner) {
    await queryRunner.query(`DROP INDEX IF EXISTS "service_accounts_one_system_per_workspace"`);
    await queryRunner.query(`
      CREATE UNIQUE INDEX "service_accounts_one_system_per_workspace"
        ON "service_accounts" ("workspace_id", "name") WHERE "system"
    `);
  }

  async down(queryRunner) {
    await queryRunner.query(`DROP INDEX IF EXISTS "service_accounts_one_system_per_workspace"`);
    // Reverting is only possible while no workspace has minted the second account. A
    // deployment that has is told so by the unique violation rather than losing a
    // credential the console is still signing with.
    await queryRunner.query(`
      CREATE UNIQUE INDEX "service_accounts_one_system_per_workspace"
        ON "service_accounts" ("workspace_id") WHERE "system"
    `);
  }
}

module.exports = { ConsoleBypassAccount1773900000000 };
