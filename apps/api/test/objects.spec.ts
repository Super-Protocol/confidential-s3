import { decodeAccessKey, deriveSecretKey } from '@confidential-s3/contracts';
import { hashToken } from '../src/crypto/one-time-token';
import { ConsoleCredentialsService } from '../src/objects/console-credentials.service';
import { createHarness, type Harness, signInAsAdmin } from './harness';

/**
 * The console's object routes need a running gateway, so the data path itself is
 * covered by the console end-to-end suite (`tests/console-e2e`). What is testable here
 * is the part that lives in this database: the credential the console signs with, and
 * the fact that no workspace member can see or touch it.
 */
describe('object browsing', () => {
  let harness: Harness;
  let token: string;

  beforeAll(async () => {
    harness = await createHarness();
  });
  afterAll(() => harness.close());
  beforeEach(async () => {
    await harness.reset();
    token = await signInAsAdmin(harness);
  });

  const auth = () => ({ Authorization: `Bearer ${token}` });

  const createBucket = async (name = 'photos') => {
    const { body } = await harness.http().post('/api/buckets').set(auth()).send({ name, mode: 'internal' }).expect(201);
    return body;
  };

  const workspaceOf = async (): Promise<string> => {
    const { body } = await harness.http().get('/api/workspaces/current').set(auth()).expect(200);
    return body.id;
  };

  it('says so plainly when the deployment has no data plane configured', async () => {
    const bucket = await createBucket();

    // The harness leaves GATEWAY_S3_ENDPOINT unset, which is the state of a control
    // plane deployed without the gateway reachable. Browsing has to name the reason.
    const response = await harness.http().get(`/api/buckets/${bucket.id}/objects`).set(auth()).expect(503);
    expect(response.body.message).toContain('GATEWAY_S3_ENDPOINT');
  });

  it('mints one console credential per workspace and reuses it', async () => {
    const credentials = harness.app.get(ConsoleCredentialsService);
    const workspaceId = await workspaceOf();
    const bucket = await createBucket();
    const other = await createBucket('documents');

    const first = await credentials.forBucket(workspaceId, bucket.id);
    const second = await credentials.forBucket(workspaceId, other.id);

    expect(first.accessKey).toBe(second.accessKey);
    expect(first.secretKey).toBe(second.secretKey);

    const saId = decodeAccessKey(first.accessKey).saId;
    const [row] = await harness.dataSource.query('SELECT salt, "system" FROM service_accounts WHERE id = $1', [saId]);
    expect(row.system).toBe(true);
    expect(deriveSecretKey(first.accessKey, row.salt)).toBe(first.secretKey);
  });

  it('grants the console account every action but lock_bypass, the first time a bucket is browsed', async () => {
    const credentials = harness.app.get(ConsoleCredentialsService);
    const workspaceId = await workspaceOf();
    const bucket = await createBucket();

    await credentials.forBucket(workspaceId, bucket.id);
    await credentials.forBucket(workspaceId, bucket.id);

    const rows = await harness.dataSource.query(
      'SELECT action FROM gateway_policy_rules WHERE object = $1 ORDER BY action',
      [`/s3/${bucket.id}/**`],
    );
    // Everything the console needs to show and set a retention (ADR-002 §8), and
    // deliberately *not* `lock_bypass`: bypassing a governance retention from the console
    // would be a break-glass path, and ADR-002 open question 3 leaves that decision open
    // rather than taking it by accident through a spread of POLICY_ACTIONS.
    expect(rows.map((row: { action: string }) => row.action)).toEqual([
      'delete',
      'list',
      'lock_read',
      'lock_write',
      'read',
      'write',
    ]);
  });

  it('keeps the console account out of the service-account API entirely', async () => {
    const credentials = harness.app.get(ConsoleCredentialsService);
    const workspaceId = await workspaceOf();
    const bucket = await createBucket();
    const saId = decodeAccessKey((await credentials.forBucket(workspaceId, bucket.id)).accessKey).saId;

    const listed = await harness.http().get('/api/service-accounts').set(auth()).expect(200);
    expect(listed.body).toEqual([]);

    // Not merely hidden from the list: unreachable by id, so its key cannot be rotated
    // or its grants revoked from the screen that manages ordinary accounts.
    await harness.http().get(`/api/service-accounts/${saId}`).set(auth()).expect(404);
    await harness.http().post(`/api/service-accounts/${saId}/keys`).set(auth()).expect(404);
    await harness.http().delete(`/api/service-accounts/${saId}`).set(auth()).expect(404);
  });

  it("does not let one workspace browse another workspace's bucket", async () => {
    const bucket = await createBucket();

    // A second workspace with a member of its own, reached through the same API.
    const workspaceId = (
      await harness.dataSource.query(`INSERT INTO workspaces (name, slug) VALUES ('Other', 'other') RETURNING id`)
    )[0].id;
    await harness.dataSource.query(
      `INSERT INTO users (workspace_id, email, role, status, bootstrap_token_hash, bootstrap_token_expires_at)
       VALUES ($1, 'other@example.com', 'admin', 'invited', $2, now() + interval '1 hour')`,
      [workspaceId, hashToken('other-token')],
    );
    const outsider = await harness
      .http()
      .post('/api/auth/redeem')
      .send({ email: 'other@example.com', token: 'other-token', password: 'other-password-1' })
      .expect(200);

    await harness
      .http()
      .get(`/api/buckets/${bucket.id}/objects`)
      .set({ Authorization: `Bearer ${outsider.body.accessToken}` })
      .expect(404);
  });
});
