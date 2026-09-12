import { ADMIN_EMAIL, createHarness, type Harness, signInAsAdmin, signInAsMember } from './harness';

describe('workspace membership', () => {
  let harness: Harness;
  let admin: string;

  beforeAll(async () => {
    harness = await createHarness();
  });
  afterAll(() => harness.close());
  beforeEach(async () => {
    await harness.reset();
    admin = await signInAsAdmin(harness);
  });

  const asAdmin = () => ({ Authorization: `Bearer ${admin}` });

  it('invites a user, who redeems the token and lands in the same workspace', async () => {
    const invite = await harness
      .http()
      .post('/api/users')
      .set(asAdmin())
      .send({ email: 'Member@Example.com', role: 'user' })
      .expect(201);

    expect(invite.body.user).toMatchObject({ email: 'member@example.com', role: 'user', status: 'invited' });
    expect(invite.body.inviteToken).toEqual(expect.any(String));

    const session = await harness
      .http()
      .post('/api/auth/redeem')
      .send({ email: 'member@example.com', token: invite.body.inviteToken, password: 'member-password-1' })
      .expect(200);

    expect(session.body.user.workspaceId).toBe(invite.body.user.workspaceId);
  });

  it('never returns a password hash or a token digest', async () => {
    await harness.http().post('/api/users').set(asAdmin()).send({ email: 'm@example.com', role: 'user' }).expect(201);
    const listed = await harness.http().get('/api/users').set(asAdmin()).expect(200);

    for (const user of listed.body) {
      expect(Object.keys(user).sort()).toEqual(['createdAt', 'email', 'id', 'role', 'status', 'workspaceId']);
    }
  });

  it('refuses a second account for the same address', async () => {
    await harness.http().post('/api/users').set(asAdmin()).send({ email: 'm@example.com', role: 'user' }).expect(201);
    await harness.http().post('/api/users').set(asAdmin()).send({ email: 'M@Example.com', role: 'user' }).expect(409);
  });

  it('keeps the roster away from non-admins', async () => {
    const member = await signInAsMember(harness, admin, 'member@example.com');
    const asMember = { Authorization: `Bearer ${member}` };

    await harness.http().get('/api/users').set(asMember).expect(403);
    await harness.http().post('/api/users').set(asMember).send({ email: 'x@example.com', role: 'user' }).expect(403);
  });

  it('re-invites, which resets the password by requiring a fresh token', async () => {
    const member = await signInAsMember(harness, admin, 'member@example.com');
    const { body: listed } = await harness.http().get('/api/users').set(asAdmin()).expect(200);
    const memberId = listed.find((user: { email: string }) => user.email === 'member@example.com').id;

    const reinvite = await harness.http().post(`/api/users/${memberId}/invite`).set(asAdmin()).expect(201);
    expect(reinvite.body.user.status).toBe('invited');

    // The old session's password no longer works; the new token does.
    await harness
      .http()
      .post('/api/auth/login')
      .send({ email: 'member@example.com', password: 'member-password-1' })
      .expect(401);
    await harness
      .http()
      .post('/api/auth/redeem')
      .send({ email: 'member@example.com', token: reinvite.body.inviteToken, password: 'a-new-password-1' })
      .expect(200);
    expect(member).toEqual(expect.any(String));
  });

  it('will not leave the workspace without an admin who can sign in', async () => {
    const { body: listed } = await harness.http().get('/api/users').set(asAdmin()).expect(200);
    const adminId = listed.find((user: { email: string }) => user.email === ADMIN_EMAIL).id;

    // Every route to a locked-out workspace is refused for the last active admin.
    await harness.http().patch(`/api/users/${adminId}`).set(asAdmin()).send({ role: 'user' }).expect(400);
    await harness.http().patch(`/api/users/${adminId}`).set(asAdmin()).send({ status: 'disabled' }).expect(400);
    await harness.http().post(`/api/users/${adminId}/invite`).set(asAdmin()).expect(400);
    await harness.http().delete(`/api/users/${adminId}`).set(asAdmin()).expect(400);
  });

  it('allows the same changes once a second admin exists', async () => {
    const second = await harness
      .http()
      .post('/api/users')
      .set(asAdmin())
      .send({ email: 'second@example.com', role: 'admin' })
      .expect(201);
    await harness
      .http()
      .post('/api/auth/redeem')
      .send({ email: 'second@example.com', token: second.body.inviteToken, password: 'second-password-1' })
      .expect(200);

    const { body: listed } = await harness.http().get('/api/users').set(asAdmin()).expect(200);
    const adminId = listed.find((user: { email: string }) => user.email === ADMIN_EMAIL).id;

    await harness.http().patch(`/api/users/${adminId}`).set(asAdmin()).send({ role: 'user' }).expect(200);
  });

  it('validates the body rather than quietly accepting it', async () => {
    await harness.http().post('/api/users').set(asAdmin()).send({ email: 'not-an-email', role: 'user' }).expect(400);
    await harness.http().post('/api/users').set(asAdmin()).send({ email: 'a@b.com', role: 'root' }).expect(400);
    // forbidNonWhitelisted: a misspelled field is an error, not a setting that did nothing.
    await harness
      .http()
      .post('/api/users')
      .set(asAdmin())
      .send({ email: 'a@b.com', role: 'user', admin: true })
      .expect(400);
  });

  it('renames the workspace for an admin only', async () => {
    const member = await signInAsMember(harness, admin, 'member@example.com');

    await harness.http().get('/api/workspaces/current').set(asAdmin()).expect(200);
    await harness
      .http()
      .get('/api/workspaces/current')
      .set({ Authorization: `Bearer ${member}` })
      .expect(200);
    await harness
      .http()
      .patch('/api/workspaces/current')
      .set({ Authorization: `Bearer ${member}` })
      .send({ name: 'Nope' })
      .expect(403);

    const renamed = await harness
      .http()
      .patch('/api/workspaces/current')
      .set(asAdmin())
      .send({ name: 'Acme' })
      .expect(200);
    expect(renamed.body.name).toBe('Acme');
  });
});
