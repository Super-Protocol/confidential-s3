import { BootstrapService } from '../src/bootstrap/bootstrap.service';
import { ADMIN_EMAIL, ADMIN_PASSWORD, BOOTSTRAP_TOKEN, createHarness, type Harness, signInAsAdmin } from './harness';

describe('bootstrap and authentication', () => {
  let harness: Harness;

  beforeAll(async () => {
    harness = await createHarness();
  });
  afterAll(() => harness.close());
  beforeEach(() => harness.reset());

  it('seeds the workspace and admin from the marketplace consumer', async () => {
    const [workspace] = await harness.dataSource.query('SELECT name, slug FROM workspaces');
    const [admin] = await harness.dataSource.query('SELECT email, role, status, password_hash FROM users');

    expect(workspace).toMatchObject({ name: 'Test Workspace', slug: 'test-workspace' });
    expect(admin).toMatchObject({ email: ADMIN_EMAIL, role: 'admin', status: 'invited', password_hash: null });
  });

  it('takes the admin from bootstrap token to a working session', async () => {
    const redeem = await harness
      .http()
      .post('/api/auth/redeem')
      .send({ email: ADMIN_EMAIL, token: BOOTSTRAP_TOKEN, password: ADMIN_PASSWORD })
      .expect(200);

    expect(redeem.body.accessToken).toEqual(expect.any(String));
    expect(redeem.body.user).toMatchObject({ email: ADMIN_EMAIL, role: 'admin' });

    const me = await harness
      .http()
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${redeem.body.accessToken}`)
      .expect(200);
    expect(me.body).toMatchObject({ email: ADMIN_EMAIL, role: 'admin' });

    await harness.http().post('/api/auth/login').send({ email: ADMIN_EMAIL, password: ADMIN_PASSWORD }).expect(200);
  });

  it('spends the bootstrap token on first use', async () => {
    await signInAsAdmin(harness);

    await harness
      .http()
      .post('/api/auth/redeem')
      .send({ email: ADMIN_EMAIL, token: BOOTSTRAP_TOKEN, password: 'another-password-1' })
      .expect(401);
  });

  it('accepts the admin address in any case, as the consumer may have typed it', async () => {
    await harness
      .http()
      .post('/api/auth/redeem')
      .send({ email: 'ADMIN@Example.com', token: BOOTSTRAP_TOKEN, password: ADMIN_PASSWORD })
      .expect(200);
  });

  it('rejects a wrong token, and a redeem for an address that has no invite', async () => {
    await harness
      .http()
      .post('/api/auth/redeem')
      .send({ email: ADMIN_EMAIL, token: 'wrong', password: ADMIN_PASSWORD })
      .expect(401);

    await harness
      .http()
      .post('/api/auth/redeem')
      .send({ email: 'nobody@example.com', token: BOOTSTRAP_TOKEN, password: ADMIN_PASSWORD })
      .expect(401);
  });

  it('rejects an expired token', async () => {
    await harness.dataSource.query(`UPDATE users SET bootstrap_token_expires_at = now() - interval '1 hour'`);

    await harness
      .http()
      .post('/api/auth/redeem')
      .send({ email: ADMIN_EMAIL, token: BOOTSTRAP_TOKEN, password: ADMIN_PASSWORD })
      .expect(401);
  });

  it('answers a wrong password and an unknown address identically', async () => {
    await signInAsAdmin(harness);

    const wrongPassword = await harness
      .http()
      .post('/api/auth/login')
      .send({ email: ADMIN_EMAIL, password: 'not-the-password' })
      .expect(401);
    const unknownUser = await harness
      .http()
      .post('/api/auth/login')
      .send({ email: 'nobody@example.com', password: 'not-the-password' })
      .expect(401);

    // Otherwise the login form tells an attacker which addresses have accounts here.
    expect(wrongPassword.body.message).toBe(unknownUser.body.message);
  });

  it('refuses an invited account that has not chosen a password yet', async () => {
    await harness.http().post('/api/auth/login').send({ email: ADMIN_EMAIL, password: '' }).expect(401);
  });

  it('requires a session for everything that is not login or redeem', async () => {
    await harness.http().get('/api/auth/me').expect(401);
    await harness.http().get('/api/buckets').expect(401);
    await harness.http().get('/api/buckets').set('Authorization', 'Bearer nonsense').expect(401);
    await harness.http().get('/api/buckets').set('Authorization', 'Basic abc').expect(401);
  });

  it('changes a password and invalidates the old one', async () => {
    const token = await signInAsAdmin(harness);

    await harness
      .http()
      .post('/api/auth/password')
      .set('Authorization', `Bearer ${token}`)
      .send({ currentPassword: ADMIN_PASSWORD, newPassword: 'a-brand-new-password' })
      .expect(204);

    await harness.http().post('/api/auth/login').send({ email: ADMIN_EMAIL, password: ADMIN_PASSWORD }).expect(401);
    await harness
      .http()
      .post('/api/auth/login')
      .send({ email: ADMIN_EMAIL, password: 'a-brand-new-password' })
      .expect(200);
  });

  it('refuses a password change without the current password, or to the same value', async () => {
    const token = await signInAsAdmin(harness);
    const auth = { Authorization: `Bearer ${token}` };

    await harness
      .http()
      .post('/api/auth/password')
      .set(auth)
      .send({ currentPassword: 'wrong', newPassword: 'a-brand-new-password' })
      .expect(401);

    await harness
      .http()
      .post('/api/auth/password')
      .set(auth)
      .send({ currentPassword: ADMIN_PASSWORD, newPassword: ADMIN_PASSWORD })
      .expect(400);
  });

  it('enforces a minimum password length at the edge', async () => {
    await harness
      .http()
      .post('/api/auth/redeem')
      .send({ email: ADMIN_EMAIL, token: BOOTSTRAP_TOKEN, password: 'short' })
      .expect(400);
  });

  it('re-arms an unredeemed token on restart, but never over an active admin', async () => {
    // The recovery path for a mislaid bootstrap token: redeploy with a new one.
    const [before] = await harness.dataSource.query('SELECT bootstrap_token_hash FROM users');
    await harness.reset();
    const [rearmed] = await harness.dataSource.query('SELECT bootstrap_token_hash FROM users');
    expect(rearmed.bootstrap_token_hash).toBe(before.bootstrap_token_hash);

    // Once the admin is active the deploy-time token must not become a standing reset.
    await signInAsAdmin(harness);
    await harness.app.get(BootstrapService).onApplicationBootstrap();

    const [after] = await harness.dataSource.query('SELECT status, bootstrap_token_hash FROM users');
    expect(after).toMatchObject({ status: 'active', bootstrap_token_hash: null });
  });

  it('reports readiness only while the database answers', async () => {
    await harness.http().get('/healthz').expect(200);
    await harness.http().get('/readyz').expect(200, { status: 'ok', service: 'confidential-s3-api' });
  });
});
