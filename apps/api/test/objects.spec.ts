import { decodeAccessKey, deriveSecretKey } from '@confidential-s3/contracts';
import { hashToken } from '../src/crypto/one-time-token';
import {
  CONSOLE_BYPASS_SERVICE_ACCOUNT_NAME,
  ConsoleCredentialsService,
} from '../src/objects/console-credentials.service';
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
    // deliberately *not* `lock_bypass`. The console does offer a governance override —
    // to an admin, as a deliberate second step — but it signs that with a second
    // credential minted for the purpose, so the key every listing, download and upload
    // uses cannot delete an object a retention is protecting.
    expect(rows.map((row: { action: string }) => row.action)).toEqual([
      'delete',
      'list',
      'lock_read',
      'lock_write',
      'read',
      'write',
    ]);
  });

  it('reports when the console was granted a bucket, which is how a sync delay is recognised', async () => {
    const credentials = harness.app.get(ConsoleCredentialsService);
    const workspaceId = await workspaceOf();
    const bucket = await createBucket();

    // Nothing has browsed it, so there is no grant and an `AccessDenied` from the data
    // plane would be a real one rather than a propagation delay (SUP-1010).
    expect(await credentials.lastGrantedAt(workspaceId, bucket.id)).toBeNull();

    const before = Date.now();
    await credentials.forBucket(workspaceId, bucket.id);
    const granted = await credentials.lastGrantedAt(workspaceId, bucket.id);

    expect(granted).toBeInstanceOf(Date);
    // Allow a second of slack either way: the timestamp is Postgres's and the clock
    // here is this process's, which is exactly why the window has slack too.
    expect((granted as Date).getTime()).toBeGreaterThan(before - 1_000);

    // Another workspace's question about the same bucket id is not this grant.
    expect(await credentials.lastGrantedAt('00000000-0000-0000-0000-000000000000', bucket.id)).toBeNull();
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

/**
 * The lock routes the file browser calls (ADR-002 §2, §6).
 *
 * Writing a retention needs a running gateway, so the round trip lives in
 * `tests/console-e2e`. What is answerable here is everything the control plane decides
 * before the data plane is touched — whether the caller may bypass, whether the bucket
 * can hold a lock at all — plus the credential a bypass is signed with, which only this
 * database can show.
 */
describe('object lock through the console', () => {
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

  const createBucket = async (body: Record<string, unknown>) => {
    const response = await harness.http().post('/api/buckets').set(auth()).send(body).expect(201);
    return response.body;
  };

  const workspaceOf = async (): Promise<string> => {
    const { body } = await harness.http().get('/api/workspaces/current').set(auth()).expect(200);
    return body.id;
  };

  /** A second member, who is a `user` rather than an admin. */
  const signInAsMember = async (): Promise<string> => {
    const invited = await harness
      .http()
      .post('/api/users')
      .set(auth())
      .send({ email: 'member@example.com', role: 'user' })
      .expect(201);
    const redeemed = await harness
      .http()
      .post('/api/auth/redeem')
      .send({ email: 'member@example.com', token: invited.body.inviteToken, password: 'member-password-1' })
      .expect(200);
    return redeemed.body.accessToken;
  };

  it('reports no lock for a bucket created without one, without needing a data plane', async () => {
    const bucket = await createBucket({ name: 'photos', mode: 'internal' });

    // The harness leaves GATEWAY_S3_ENDPOINT unset, so anything that reaches the gateway
    // answers 503 — which makes this a test that the question is answered here.
    const response = await harness
      .http()
      .get(`/api/buckets/${bucket.id}/objects/lock?key=a.bin`)
      .set(auth())
      .expect(200);
    expect(response.body).toEqual({ lock: null });
  });

  it('refuses a retention on a bucket that was created without Object Lock', async () => {
    const bucket = await createBucket({ name: 'photos', mode: 'internal' });

    const refused = await harness
      .http()
      .put(`/api/buckets/${bucket.id}/objects/retention`)
      .set(auth())
      .send({ key: 'a.bin', mode: 'GOVERNANCE', retainUntil: '2027-01-01T00:00:00.000Z' })
      .expect(409);
    expect(refused.body.message).toContain('without Object Lock');

    await harness
      .http()
      .put(`/api/buckets/${bucket.id}/objects/legal-hold`)
      .set(auth())
      .send({ key: 'a.bin', status: 'ON' })
      .expect(409);
  });

  it('refuses a retention that is a mode without a date, or a date without a mode', async () => {
    const bucket = await createBucket({ name: 'vault', mode: 'internal', objectLockEnabled: true });

    for (const body of [
      { key: 'a.bin', mode: 'GOVERNANCE' },
      { key: 'a.bin', retainUntil: '2027-01-01T00:00:00.000Z' },
    ]) {
      const refused = await harness
        .http()
        .put(`/api/buckets/${bucket.id}/objects/retention`)
        .set(auth())
        .send(body)
        .expect(400);
      expect(refused.body.message).toContain('must be set together');
    }
  });

  it('refuses a governance bypass to a user, before the data plane is reached', async () => {
    const bucket = await createBucket({ name: 'vault', mode: 'internal', objectLockEnabled: true });
    const member = { Authorization: `Bearer ${await signInAsMember()}` };

    // 403 and not 503: the role decides this, and it decides it here. ADR-002 §6 makes a
    // governance override separately grantable, and this console grants it to an admin.
    const refused = await harness
      .http()
      .post(`/api/buckets/${bucket.id}/objects/delete`)
      .set(member)
      .send({ keys: ['a.bin'], bypassGovernance: true })
      .expect(403);
    expect(refused.body.message).toContain('admin role');

    await harness
      .http()
      .put(`/api/buckets/${bucket.id}/objects/retention`)
      .set(member)
      .send({ key: 'a.bin', bypassGovernance: true })
      .expect(403);

    // Without the bypass the same member reaches the data plane, which is unconfigured
    // here — so the refusal above was about the override and not about the member.
    await harness
      .http()
      .post(`/api/buckets/${bucket.id}/objects/delete`)
      .set(member)
      .send({ keys: ['a.bin'] })
      .expect(503);
  });

  it('signs a bypass with a second credential, minted only when one is asked for', async () => {
    const credentials = harness.app.get(ConsoleCredentialsService);
    const workspaceId = await workspaceOf();
    const bucket = await createBucket({ name: 'vault', mode: 'internal', objectLockEnabled: true });

    const browse = await credentials.forBucket(workspaceId, bucket.id);
    const systemAccounts = async () =>
      harness.dataSource.query('SELECT name FROM service_accounts WHERE "system" ORDER BY name');

    // Browsing does not create it: a workspace that never overrides a retention has no
    // credential in it that could.
    expect(await systemAccounts()).toEqual([{ name: 'console' }]);

    const bypass = await credentials.bypassForBucket(workspaceId, bucket.id);
    expect(bypass.accessKey).not.toBe(browse.accessKey);
    expect(await systemAccounts()).toEqual([{ name: 'console' }, { name: CONSOLE_BYPASS_SERVICE_ACCOUNT_NAME }]);

    // Asking twice is the same credential, as for the browsing one.
    expect((await credentials.bypassForBucket(workspaceId, bucket.id)).accessKey).toBe(bypass.accessKey);

    const actionsOf = async (accessKey: string) => {
      const { saId } = decodeAccessKey(accessKey);
      const rows = await harness.dataSource.query(
        'SELECT action FROM gateway_policy_rules WHERE subject = $1 AND object = $2 ORDER BY action',
        [saId, `/s3/${bucket.id}/**`],
      );
      return rows.map((row: { action: string }) => row.action);
    };

    // The split that is the point of the second account: only one of them can bypass, and
    // it is not the one in constant use. It also carries no `read` and no `list`, because
    // a bypass is only ever used to delete, overwrite or lift a lock.
    expect(await actionsOf(bypass.accessKey)).toEqual(['delete', 'lock_bypass', 'lock_write', 'write']);
    expect(await actionsOf(browse.accessKey)).not.toContain('lock_bypass');
  });

  it('keeps the bypass credential out of the service-account API too', async () => {
    const credentials = harness.app.get(ConsoleCredentialsService);
    const workspaceId = await workspaceOf();
    const bucket = await createBucket({ name: 'vault', mode: 'internal', objectLockEnabled: true });
    const { saId } = decodeAccessKey((await credentials.bypassForBucket(workspaceId, bucket.id)).accessKey);

    expect((await harness.http().get('/api/service-accounts').set(auth()).expect(200)).body).toEqual([]);
    // Unreachable by id, so nobody can rotate the key a bypass is signed with or revoke
    // its grant from the screen that manages ordinary accounts.
    await harness.http().get(`/api/service-accounts/${saId}`).set(auth()).expect(404);
    await harness.http().delete(`/api/service-accounts/${saId}`).set(auth()).expect(404);
  });
});
