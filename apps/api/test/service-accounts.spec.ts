import { decodeAccessKey, deriveSecretKey } from '@confidential-s3/contracts';
import { createHarness, type Harness, signInAsAdmin, signInAsMember } from './harness';

describe('service accounts', () => {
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

  const createAccount = (name = 'robot') =>
    harness.http().post('/api/service-accounts').set(auth()).send({ name }).expect(201);

  const createBucket = (name = 'photos') =>
    harness.http().post('/api/buckets').set(auth()).send({ name, mode: 'internal' }).expect(201);

  it('issues credentials the gateway can reproduce from the stored salt', async () => {
    const { body } = await createAccount();

    expect(decodeAccessKey(body.accessKey)).toEqual({ saId: body.serviceAccount.id });

    // The secret is never stored — only the salt. This is the same derivation the
    // gateway runs on every request, so agreeing here is what makes the credential work.
    const [row] = await harness.dataSource.query('SELECT salt FROM service_accounts WHERE id = $1', [
      body.serviceAccount.id,
    ]);
    expect(deriveSecretKey(body.accessKey, row.salt)).toBe(body.secretKey);

    const listed = await harness.http().get('/api/service-accounts').set(auth()).expect(200);
    expect(JSON.stringify(listed.body)).not.toContain(body.secretKey);
    expect(JSON.stringify(listed.body)).not.toContain(row.salt);
  });

  it('rotates a key, invalidating the previous secret', async () => {
    const { body: created } = await createAccount();
    const rotated = await harness
      .http()
      .post(`/api/service-accounts/${created.serviceAccount.id}/keys`)
      .set(auth())
      .expect(200);

    // The access key is derived from the id, so it is stable; the secret is not.
    expect(rotated.body.accessKey).toBe(created.accessKey);
    expect(rotated.body.secretKey).not.toBe(created.secretKey);

    const [row] = await harness.dataSource.query('SELECT salt FROM service_accounts WHERE id = $1', [
      created.serviceAccount.id,
    ]);
    expect(deriveSecretKey(rotated.body.accessKey, row.salt)).toBe(rotated.body.secretKey);
    expect(deriveSecretKey(created.accessKey, row.salt)).not.toBe(created.secretKey);
  });

  it('keeps the salt through an unrelated update', async () => {
    const { body: created } = await createAccount();
    const [before] = await harness.dataSource.query('SELECT salt FROM service_accounts WHERE id = $1', [
      created.serviceAccount.id,
    ]);

    await harness
      .http()
      .patch(`/api/service-accounts/${created.serviceAccount.id}`)
      .set(auth())
      .send({ description: 'renamed' })
      .expect(200);

    // `salt` is not selected by default, so an update that round-trips the entity could
    // quietly clear it — and every credential of this account with it.
    const [after] = await harness.dataSource.query('SELECT salt FROM service_accounts WHERE id = $1', [
      created.serviceAccount.id,
    ]);
    expect(after.salt).toBe(before.salt);
    expect(deriveSecretKey(created.accessKey, after.salt)).toBe(created.secretKey);
  });

  describe('minting for an attested caller', () => {
    const mint = (id: string, body: unknown) =>
      harness.http().post(`/api/service-accounts/${id}/credentials`).set(auth()).send(body);

    it('packs the evidence into the envelope and derives the secret from it', async () => {
      const { body: plain } = await createAccount();
      const id = plain.serviceAccount.id;

      const { body: attested } = await mint(id, {
        evidenceToken: 'tok-abc',
        evidenceSource: 'https://evidence.example/v1/{token}',
      }).expect(200);

      expect(decodeAccessKey(attested.accessKey)).toEqual({
        saId: id,
        evidenceToken: 'tok-abc',
        evidenceSource: 'https://evidence.example/v1/{token}',
      });

      // The whole reason this is a control-plane endpoint: the secret is bound to the
      // envelope, so the holder of the plain credential could not have produced it.
      const [row] = await harness.dataSource.query('SELECT salt FROM service_accounts WHERE id = $1', [id]);
      expect(deriveSecretKey(attested.accessKey, row.salt)).toBe(attested.secretKey);
      expect(attested.secretKey).not.toBe(plain.secretKey);
    });

    it('leaves the salt alone, so the plain credential keeps working', async () => {
      const { body: plain } = await createAccount();
      const id = plain.serviceAccount.id;
      const [before] = await harness.dataSource.query('SELECT salt FROM service_accounts WHERE id = $1', [id]);

      await mint(id, { evidenceToken: 'tok-abc' }).expect(200);

      const [after] = await harness.dataSource.query('SELECT salt FROM service_accounts WHERE id = $1', [id]);
      expect(after.salt).toBe(before.salt);
      expect(deriveSecretKey(plain.accessKey, after.salt)).toBe(plain.secretKey);
    });

    it('omits the source when none is given, leaving the gateway its own default', async () => {
      const { body: plain } = await createAccount();
      const { body: attested } = await mint(plain.serviceAccount.id, { evidenceToken: 'tok-abc' }).expect(200);

      expect(decodeAccessKey(attested.accessKey)).toEqual({
        saId: plain.serviceAccount.id,
        evidenceToken: 'tok-abc',
      });
    });

    it('refuses a token that is missing or empty, and a source that could never be fetched', async () => {
      const { body: plain } = await createAccount();
      const id = plain.serviceAccount.id;

      await mint(id, {}).expect(400);
      await mint(id, { evidenceToken: '' }).expect(400);
      // Whitespace gets past `@IsNotEmpty` and would otherwise mint an envelope carrying
      // an empty token — which the gateway reads as evidence, and can never resolve.
      await mint(id, { evidenceToken: '   ' }).expect(400);
      // A typo cannot be corrected after the fact — the secret is derived from the
      // envelope — so it is worth refusing here rather than as a 403 from the data plane.
      await mint(id, { evidenceToken: 'tok-abc', evidenceSource: 'evidence.example/v1' }).expect(400);
      await mint(id, { evidenceToken: 'tok-abc', evidenceSource: 'file:///etc/passwd' }).expect(400);
    });

    it('will not mint for an account of another workspace', async () => {
      const [other] = await harness.dataSource.query(
        `INSERT INTO workspaces (name, slug) VALUES ('Other', 'other-mint') RETURNING id`,
      );
      const [theirs] = await harness.dataSource.query(
        `INSERT INTO service_accounts (workspace_id, name, salt, enabled, key_issued_at)
         VALUES ($1, 'theirs', 'salt', true, now()) RETURNING id`,
        [other.id],
      );

      await mint(theirs.id, { evidenceToken: 'tok-abc' }).expect(404);
    });
  });

  it('refuses a duplicate name within the workspace', async () => {
    await createAccount('robot');
    await harness.http().post('/api/service-accounts').set(auth()).send({ name: 'robot' }).expect(409);
  });

  it('grants, re-grants and revokes access to a bucket', async () => {
    const { body: sa } = await createAccount();
    const { body: bucket } = await createBucket();
    const path = `/api/service-accounts/${sa.serviceAccount.id}/grants/${bucket.id}`;

    const granted = await harness
      .http()
      .put(path)
      .set(auth())
      .send({ actions: ['read', 'list'] })
      .expect(200);
    expect(granted.body).toEqual({ bucketId: bucket.id, actions: ['read', 'list'] });

    // PUT is an upsert: the console sends the whole set of checkboxes.
    const regranted = await harness
      .http()
      .put(path)
      .set(auth())
      .send({ actions: ['read', 'write'] })
      .expect(200);
    expect(regranted.body.actions).toEqual(['read', 'write']);

    const { body: grants } = await harness
      .http()
      .get(`/api/service-accounts/${sa.serviceAccount.id}/grants`)
      .set(auth())
      .expect(200);
    expect(grants).toHaveLength(1);

    await harness.http().delete(path).set(auth()).expect(204);
    await harness.http().delete(path).set(auth()).expect(404);
  });

  it('rejects unknown actions and an empty grant', async () => {
    const { body: sa } = await createAccount();
    const { body: bucket } = await createBucket();
    const path = `/api/service-accounts/${sa.serviceAccount.id}/grants/${bucket.id}`;

    await harness.http().put(path).set(auth()).send({ actions: [] }).expect(400);
    await harness
      .http()
      .put(path)
      .set(auth())
      .send({ actions: ['read', 'admin'] })
      .expect(400);
    await harness
      .http()
      .put(path)
      .set(auth())
      .send({ actions: ['read', 'read'] })
      .expect(400);
  });

  describe('lock_bypass is admin-only (ADR-002 §6)', () => {
    /**
     * The console offers the governance override to an admin alone, and that is worth
     * nothing unless the *grant* is admin-only too: a `user` who could tick
     * `lock_bypass` would simply mint an S3 key that overrides a `GOVERNANCE` retention
     * from any client and never open the console again.
     */
    const lockBucket = (name = 'vault') =>
      harness
        .http()
        .post('/api/buckets')
        .set(auth())
        .send({ name, mode: 'internal', objectLockEnabled: true })
        .expect(201);

    it('refuses a user who tries to grant it, and says why', async () => {
      const { body: sa } = await createAccount();
      const { body: bucket } = await lockBucket();
      const member = { Authorization: `Bearer ${await signInAsMember(harness, token, 'member@example.com')}` };
      const path = `/api/service-accounts/${sa.serviceAccount.id}/grants/${bucket.id}`;

      const refused = await harness
        .http()
        .put(path)
        .set(member)
        .send({ actions: ['read', 'write', 'delete', 'lock_write', 'lock_bypass'] })
        .expect(403);
      expect(refused.body.message).toContain('admin role');

      // Nothing was stored — not even the actions the member was entitled to, because the
      // whole set is one request.
      const rules = await harness.dataSource.query('SELECT action FROM gateway_policy_rules WHERE object = $1', [
        `/s3/${bucket.id}/**`,
      ]);
      expect(rules).toEqual([]);

      // Everything short of the bypass is theirs to grant.
      await harness
        .http()
        .put(path)
        .set(member)
        .send({ actions: ['read', 'write', 'delete', 'lock_read', 'lock_write'] })
        .expect(200);
    });

    it('lets an admin grant it, and lets a user save a grant that already holds it', async () => {
      const { body: sa } = await createAccount();
      const { body: bucket } = await lockBucket();
      const path = `/api/service-accounts/${sa.serviceAccount.id}/grants/${bucket.id}`;

      await harness
        .http()
        .put(path)
        .set(auth())
        .send({ actions: ['delete', 'lock_bypass'] })
        .expect(200);

      const member = { Authorization: `Bearer ${await signInAsMember(harness, token, 'member@example.com')}` };

      // A `user` editing an admin's grant has to be able to save it. The console carries
      // the action it cannot render as a hidden field, so this is the request it sends —
      // and it is a save of what is there rather than a grant of it.
      const saved = await harness
        .http()
        .put(path)
        .set(member)
        .send({ actions: ['read', 'delete', 'lock_bypass'] })
        .expect(200);
      expect(saved.body.actions).toEqual(expect.arrayContaining(['lock_bypass', 'read', 'delete']));

      // And narrowing is always allowed: dropping it, or revoking the grant outright.
      await harness
        .http()
        .put(path)
        .set(member)
        .send({ actions: ['read', 'delete'] })
        .expect(200);
      // Which means it cannot be put back by the same member.
      await harness
        .http()
        .put(path)
        .set(member)
        .send({ actions: ['read', 'delete', 'lock_bypass'] })
        .expect(403);
    });
  });

  it('will not grant access to a bucket of another workspace', async () => {
    const { body: sa } = await createAccount();
    const other = await harness.dataSource.query(
      `INSERT INTO workspaces (name, slug) VALUES ('Other', 'other') RETURNING id`,
    );
    const [bucket] = await harness.dataSource.query(
      `INSERT INTO buckets (workspace_id, name, mode) VALUES ($1, 'theirs', 'internal') RETURNING id`,
      [other[0].id],
    );

    await harness
      .http()
      .put(`/api/service-accounts/${sa.serviceAccount.id}/grants/${bucket.id}`)
      .set(auth())
      .send({ actions: ['read'] })
      .expect(400);
  });

  describe('confinement', () => {
    it('is absent by default and can be set, read and removed', async () => {
      const { body: sa } = await createAccount();
      const path = `/api/service-accounts/${sa.serviceAccount.id}/policy`;

      expect(sa.serviceAccount.confinement).toBeNull();
      await harness.http().get(path).set(auth()).expect(404);

      const conditions = { evidenceDigest: { one_of: ['sha256:abc', 'sha256:def'] } };
      const set = await harness.http().put(path).set(auth()).send({ mode: 'simple', conditions }).expect(200);
      expect(set.body).toEqual({ mode: 'simple', conditions, rego: null });

      await harness.http().get(path).set(auth()).expect(200);
      await harness.http().delete(path).set(auth()).expect(204);
      await harness.http().delete(path).set(auth()).expect(404);
    });

    it('validates conditions against the shared schema', async () => {
      const { body: sa } = await createAccount();
      const path = `/api/service-accounts/${sa.serviceAccount.id}/policy`;
      const put = (conditions: unknown) => harness.http().put(path).set(auth()).send({ mode: 'simple', conditions });

      await put({ evidence: 'exists' }).expect(200);
      await put({ measurement: { prefix: 'sha256:' } }).expect(200);
      await put({ launchedAt: { gte: 1, lte: 2 } }).expect(200);

      await put({}).expect(400);
      await put({ evidence: 'maybe' }).expect(400);
      await put({ field: { unknown_operator: 'x' } }).expect(400);
      // regorus' glob matcher rejects ':' in a pattern, and a pattern it cannot compile
      // fails the whole evaluation rather than denying — so the schema forbids it here.
      await put({ evidenceDigest: { glob: 'sha256:*' } }).expect(400);
      await put({ evidenceDigest: { glob: 'abc*' } }).expect(200);
    });

    it('takes exactly one of conditions and rego, matching the mode', async () => {
      const { body: sa } = await createAccount();
      const path = `/api/service-accounts/${sa.serviceAccount.id}/policy`;

      await harness.http().put(path).set(auth()).send({ mode: 'simple' }).expect(400);
      await harness.http().put(path).set(auth()).send({ mode: 'advanced' }).expect(400);
      await harness
        .http()
        .put(path)
        .set(auth())
        .send({ mode: 'simple', conditions: { evidence: 'exists' }, rego: 'package x' })
        .expect(400);
      await harness.http().put(path).set(auth()).send({ mode: 'advanced', rego: 'allow { true }' }).expect(400);

      const advanced = await harness
        .http()
        .put(path)
        .set(auth())
        .send({ mode: 'advanced', rego: 'package sa_policy\n\ndefault allow = false\n' })
        .expect(200);
      expect(advanced.body).toMatchObject({ mode: 'advanced', conditions: null });
    });

    it('switches between modes without leaving the other column set', async () => {
      const { body: sa } = await createAccount();
      const path = `/api/service-accounts/${sa.serviceAccount.id}/policy`;

      await harness
        .http()
        .put(path)
        .set(auth())
        .send({ mode: 'simple', conditions: { evidence: 'exists' } })
        .expect(200);
      const advanced = await harness
        .http()
        .put(path)
        .set(auth())
        .send({ mode: 'advanced', rego: 'package sa_policy\n' })
        .expect(200);

      expect(advanced.body).toEqual({ mode: 'advanced', conditions: null, rego: 'package sa_policy\n' });
    });
  });
});
