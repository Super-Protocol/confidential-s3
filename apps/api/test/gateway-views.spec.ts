import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import conditionsSchema from '@confidential-s3/contracts/policy/conditions.schema.json';
import ruleSchema from '@confidential-s3/contracts/policy/rule.schema.json';
import Ajv2020 from 'ajv/dist/2020';
import { createHarness, type Harness, signInAsAdmin } from './harness';

/**
 * The views are the control plane's interface to the gateway
 * (docs/contracts/control-plane-state.md). These tests are the contract: they assert the
 * rows the data plane will actually read, and validate every policy rule against
 * `contracts/policy/rule.schema.json` — the same file the Rego model is written around.
 */

const GATEWAY_CONTRACT = join(
  dirname(fileURLToPath(import.meta.url)),
  '../../gateway/tests/fixtures/control-plane-contract.sql',
);

/** Not a column: everything a `CREATE TABLE` body can start a line with that is not one. */
const NOT_A_COLUMN = /^(unique|constraint|primary|foreign|check)\b/i;

/** The column names of one `CREATE TABLE` in the gateway's contract fixture. */
function columnsOf(sql: string, relation: string): string[] {
  const body = sql.split(`CREATE TABLE IF NOT EXISTS ${relation} (`)[1]?.split('\n);')[0];
  if (!body) {
    throw new Error(`${relation} is not declared in the gateway contract fixture`);
  }

  return body
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => /^[a-z_]+\s/.test(line) && !NOT_A_COLUMN.test(line))
    .map((line) => line.split(/\s/)[0]);
}
describe('the views the gateway reads', () => {
  let harness: Harness;
  let token: string;
  let validateRule: ReturnType<Ajv2020['compile']>;

  beforeAll(async () => {
    harness = await createHarness();
    const ajv = new Ajv2020({ strict: false });
    ajv.addSchema(conditionsSchema);
    validateRule = ajv.compile(ruleSchema);
  });
  afterAll(() => harness.close());
  beforeEach(async () => {
    await harness.reset();
    token = await signInAsAdmin(harness);
  });

  const auth = () => ({ Authorization: `Bearer ${token}` });

  async function scenario() {
    const { body: sa } = await harness
      .http()
      .post('/api/service-accounts')
      .set(auth())
      .send({ name: 'robot' })
      .expect(201);
    const { body: bucket } = await harness
      .http()
      .post('/api/buckets')
      .set(auth())
      .send({ name: 'photos', mode: 'internal' })
      .expect(201);

    await harness
      .http()
      .put(`/api/service-accounts/${sa.serviceAccount.id}/grants/${bucket.id}`)
      .set(auth())
      .send({ actions: ['read', 'list'] })
      .expect(200);

    return { saId: sa.serviceAccount.id as string, bucketId: bucket.id as string, accessKey: sa.accessKey as string };
  }

  const rulesFor = (saId: string) =>
    harness.dataSource.query('SELECT * FROM gateway_policy_rules WHERE subject = $1 ORDER BY action', [saId]);

  /**
   * The gateway's own select lists, verbatim from
   * `apps/gateway/crates/gateway-store/src/control_plane.rs`.
   *
   * Running them here is what makes this file a contract rather than a description of
   * one: the data plane's Rust suite seeds a standalone copy of the interface
   * (`apps/gateway/tests/fixtures/control-plane-contract.sql`), so a column the control
   * plane forgets to expose is invisible on both sides until a deployment 503s. That is
   * exactly how `gateway_buckets` shipped without `back_storage_id`.
   */
  const GATEWAY_READS = [
    'SELECT id, workspace_id, salt, enabled FROM gateway_service_accounts WHERE id = $1',
    `SELECT id, name, workspace_id, mode, back_storage_id, backend_bucket,
            object_lock_enabled, max_retention_days,
            to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS created_at
     FROM gateway_buckets WHERE workspace_id = $1 AND name = $2`,
    `SELECT id, name, workspace_id, mode, back_storage_id, backend_bucket,
            object_lock_enabled, max_retention_days,
            to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS created_at
     FROM gateway_buckets WHERE workspace_id = $1 ORDER BY name`,
    'SELECT subject, object, action, effect, conditions::text AS conditions FROM gateway_policy_rules WHERE subject = $1',
  ];

  /**
   * How the gateway loads an advanced-mode module (`PolicyStore::tenant_rego`).
   *
   * Kept out of `GATEWAY_READS` because it is the one read that legitimately returns
   * nothing for an ordinary account: almost none are confined in advanced mode.
   */
  const TENANT_REGO_READ =
    "SELECT confinement_rego FROM gateway_service_accounts WHERE id = $1 AND confinement_mode = 'advanced'";

  it('exposes every column the gateway selects', async () => {
    const { saId, bucketId } = await scenario();
    const [{ workspace_id: workspaceId }] = await harness.dataSource.query(
      'SELECT workspace_id FROM gateway_buckets WHERE id = $1',
      [bucketId],
    );

    for (const sql of GATEWAY_READS) {
      const parameters = sql.includes('$2')
        ? [workspaceId, 'photos']
        : [sql.includes('gateway_buckets') ? workspaceId : saId];
      const rows = await harness.dataSource.query(sql, parameters);
      expect(rows.length).toBeGreaterThan(0);
    }
  });

  it('expands a grant into one rule per action, in the shape the Rego model expects', async () => {
    const { saId, bucketId } = await scenario();
    const rules = await rulesFor(saId);

    expect(rules).toEqual([
      { subject: saId, object: `/s3/${bucketId}/**`, action: 'list', effect: 'allow', conditions: null },
      { subject: saId, object: `/s3/${bucketId}/**`, action: 'read', effect: 'allow', conditions: null },
    ]);

    for (const rule of rules) {
      // `conditions: null` is how SQL says absent; the wire form omits the key.
      const { conditions, ...rest } = rule;
      expect(validateRule(conditions === null ? rest : rule)).toBe(true);
    }
  });

  it('uses ** so a grant covers nested keys', async () => {
    const { saId } = await scenario();
    const [rule] = await rulesFor(saId);

    // A single `*` would stop at the first slash: the model matches with `/` as a glob
    // delimiter, so `/s3/<id>/*` admits `a.jpg` and denies `nested/a.jpg`. Pinned on the
    // gateway side by `a_whole_bucket_grant_covers_nested_keys_and_the_bucket_root`.
    expect(rule.object.endsWith('/**')).toBe(true);
  });

  it('carries simple-mode conditions onto every rule of the account', async () => {
    const { saId } = await scenario();
    const conditions = { evidenceDigest: { one_of: ['sha256:abc'] } };

    await harness
      .http()
      .put(`/api/service-accounts/${saId}/policy`)
      .set(auth())
      .send({ mode: 'simple', conditions })
      .expect(200);

    const rules = await rulesFor(saId);
    expect(rules).toHaveLength(2);
    for (const rule of rules) {
      expect(rule.conditions).toEqual(conditions);
      expect(validateRule(rule)).toBe(true);
    }
  });

  it('leaves conditions null for advanced mode, which is evaluated as its own model', async () => {
    const { saId } = await scenario();

    await harness
      .http()
      .put(`/api/service-accounts/${saId}/policy`)
      .set(auth())
      .send({ mode: 'advanced', rego: 'package sa_policy\n' })
      .expect(200);

    const rules = await rulesFor(saId);
    expect(rules.every((rule: { conditions: unknown }) => rule.conditions === null)).toBe(true);

    const [sa] = await harness.dataSource.query('SELECT * FROM gateway_service_accounts WHERE id = $1', [saId]);
    expect(sa).toMatchObject({ confinement_mode: 'advanced', confinement_rego: 'package sa_policy\n' });
  });

  it('publishes an advanced-mode module as the gateway compiles it, and only that mode', async () => {
    const { saId } = await scenario();
    const path = `/api/service-accounts/${saId}/policy`;
    const rego = 'package sa_policy\n\ndefault allow = false\n';
    const tenantRego = () => harness.dataSource.query(TENANT_REGO_READ, [saId]);

    // Simple mode is data the built-in model interprets, not a module: reading it as one
    // would confine the account to an empty policy, which denies everything.
    await harness
      .http()
      .put(path)
      .set(auth())
      .send({ mode: 'simple', conditions: { evidence: 'exists' } })
      .expect(200);
    expect(await tenantRego()).toHaveLength(0);

    await harness.http().put(path).set(auth()).send({ mode: 'advanced', rego }).expect(200);
    expect(await tenantRego()).toEqual([{ confinement_rego: rego }]);

    // Removing confinement takes the module with it, through the same path.
    await harness.http().delete(path).set(auth()).expect(204);
    expect(await tenantRego()).toHaveLength(0);
  });

  it('revokes every rule when the account is disabled, through the same path as a delete', async () => {
    const { saId } = await scenario();
    expect(await rulesFor(saId)).toHaveLength(2);

    await harness.http().patch(`/api/service-accounts/${saId}`).set(auth()).send({ enabled: false }).expect(200);
    expect(await rulesFor(saId)).toHaveLength(0);

    await harness.http().patch(`/api/service-accounts/${saId}`).set(auth()).send({ enabled: true }).expect(200);
    expect(await rulesFor(saId)).toHaveLength(2);

    await harness.http().delete(`/api/service-accounts/${saId}`).set(auth()).expect(204);
    expect(await rulesFor(saId)).toHaveLength(0);
  });

  it('drops a bucket grant with the bucket', async () => {
    const { saId, bucketId } = await scenario();

    await harness.http().delete(`/api/buckets/${bucketId}`).set(auth()).expect(204);
    expect(await rulesFor(saId)).toHaveLength(0);
  });

  it('resolves a service account the way the access-key envelope names it', async () => {
    const { saId } = await scenario();
    const [sa] = await harness.dataSource.query('SELECT * FROM gateway_service_accounts WHERE id = $1', [saId]);

    // Text, not uuid: the id travels through the access key as a string.
    expect(typeof sa.id).toBe('string');
    expect(sa).toMatchObject({ enabled: true, confinement_mode: null, confinement_rego: null });
    expect(typeof sa.salt).toBe('string');
    expect(typeof sa.workspace_id).toBe('string');
  });

  /**
   * The gateway's own tests run against a standalone copy of these relations
   * (`apps/gateway/tests/fixtures/control-plane-contract.sql`), so a column that exists
   * in one and not the other is a gap nothing else notices until the data plane runs
   * against a real control plane. That is exactly how `gateway_buckets` shipped without
   * `created_at` and `back_storage_id` — both of which the gateway's bucket query asks
   * for, and one of which `ListBuckets` cannot render a listing without.
   *
   * The `encrypted_*` tables are in the list for the same reason and one more: they are
   * relations the data plane *writes*, so a column it writes and this schema does not have
   * is not a degraded listing but a failed upload. The three `object_*` tables of ADR-002
   * are the same kind of thing — `PUT ?retention` is an S3 verb, so a lock can be created
   * without the console ever being involved.
   */
  it('exposes exactly the columns the gateway contract fixture declares', async () => {
    const fixture = readFileSync(GATEWAY_CONTRACT, 'utf8');

    for (const relation of [
      'gateway_buckets',
      'gateway_service_accounts',
      'gateway_policy_rules',
      'encrypted_objects',
      'encrypted_uploads',
      'encrypted_upload_parts',
      'object_retention',
      'object_lock_rules',
      'object_lock_upload_intents',
    ]) {
      const declared = columnsOf(fixture, relation);
      const actual: { column_name: string }[] = await harness.dataSource.query(
        'SELECT column_name FROM information_schema.columns WHERE table_name = $1',
        [relation],
      );

      expect(new Set(actual.map((row) => row.column_name)), relation).toEqual(new Set(declared));
    }
  });

  it("reports a bucket's object lock settings, and leaves an ordinary bucket unlocked", async () => {
    // ADR-002: the flag and the ceiling ride on the bucket record the gateway caches; the
    // *default rule* deliberately does not, because `PUT ?object-lock` can change it and
    // a cached view would hide that from the GET after it.
    const { body: plain } = await harness
      .http()
      .post('/api/buckets')
      .set(auth())
      .send({ name: 'plain', mode: 'internal' })
      .expect(201);
    const { body: locked } = await harness
      .http()
      .post('/api/buckets')
      .set(auth())
      .send({
        name: 'vault',
        mode: 'internal',
        objectLockEnabled: true,
        maxRetentionDays: 365,
        defaultRetention: { mode: 'GOVERNANCE', days: 30 },
      })
      .expect(201);

    const row = async (id: string) =>
      (await harness.dataSource.query('SELECT * FROM gateway_buckets WHERE id = $1', [id]))[0];

    expect(await row(plain.id)).toMatchObject({ object_lock_enabled: false, max_retention_days: null });
    expect(await row(locked.id)).toMatchObject({ object_lock_enabled: true, max_retention_days: 365 });

    const [rule] = await harness.dataSource.query('SELECT * FROM object_lock_rules WHERE bucket_id = $1', [locked.id]);
    expect(rule).toMatchObject({ mode: 'GOVERNANCE', days: 30, years: null });
  });

  it('expands a lock grant into its own rules, which the rule schema accepts', async () => {
    // ADR-002 §8's three actions travel the same path as the other four — the view
    // unnests whatever the grant holds — so the only thing that could have refused them
    // is the CHECK constraint the migration widened.
    const { saId, bucketId } = await scenario();

    await harness
      .http()
      .put(`/api/service-accounts/${saId}/grants/${bucketId}`)
      .set(auth())
      .send({ actions: ['read', 'lock_read', 'lock_write', 'lock_bypass'] })
      .expect(200);

    const rules = await rulesFor(saId);
    expect(rules.map((rule: { action: string }) => rule.action)).toEqual([
      'lock_bypass',
      'lock_read',
      'lock_write',
      'read',
    ]);
    for (const rule of rules) {
      const { conditions, ...rest } = rule;
      expect(validateRule(conditions === null ? rest : rule)).toBe(true);
    }
  });

  it('resolves a bucket name to its id and backend, credentials still sealed', async () => {
    const { body: storage } = await harness
      .http()
      .post('/api/back-storages')
      .set(auth())
      .send({
        name: 'primary',
        endpoint: 'https://s3.example.com',
        accessKeyId: 'AKIAEXAMPLE',
        secretAccessKey: 'backend-secret',
      })
      .expect(201);
    const { body: bucket } = await harness
      .http()
      .post('/api/buckets')
      .set(auth())
      .send({ name: 'external', mode: 'external', backStorageId: storage.id, backendBucket: 'remote' })
      .expect(201);

    const [row] = await harness.dataSource.query('SELECT * FROM gateway_buckets WHERE name = $1', ['external']);
    expect(row).toMatchObject({
      id: bucket.id,
      name: 'external',
      mode: 'external',
      backend_bucket: 'remote',
      endpoint: 'https://s3.example.com',
      region: 'us-east-1',
      force_path_style: true,
    });
    // The gateway opens these with the master key; the view does not decrypt.
    expect(row.secret_access_key_enc).not.toContain('backend-secret');

    const [internal] = await harness.dataSource.query(
      `INSERT INTO buckets (workspace_id, name, mode) SELECT id, 'plain', 'internal' FROM workspaces RETURNING id`,
    );
    const [internalRow] = await harness.dataSource.query('SELECT * FROM gateway_buckets WHERE id = $1', [internal.id]);
    expect(internalRow).toMatchObject({ mode: 'internal', endpoint: null, backend_bucket: null });
  });

  it('notifies on every change the gateway caches, so a cache can be invalidated', async () => {
    const listener = await harness.dataSource.driver.obtainMasterConnection();
    const received: { entity: string; id: string }[] = [];

    try {
      const [connection] = listener;
      connection.on('notification', (message: { payload: string }) => received.push(JSON.parse(message.payload)));
      await connection.query('LISTEN control_plane_changed');

      const { saId } = await scenario();
      await new Promise((resolve) => setTimeout(resolve, 200));

      expect(received.map((event) => event.entity)).toEqual(
        expect.arrayContaining(['service_accounts', 'buckets', 'service_account_grants']),
      );
      expect(received.some((event) => event.id === saId)).toBe(true);
    } finally {
      listener[1]?.();
    }
  });
});
