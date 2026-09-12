import { createHarness, type Harness, signInAsAdmin, signInAsMember } from './harness';

const CREDENTIALS = { accessKeyId: 'AKIAEXAMPLE1234', secretAccessKey: 'very-secret-backend-key' };

describe('back storages and buckets', () => {
  let harness: Harness;
  let admin: string;
  let member: string;

  beforeAll(async () => {
    harness = await createHarness();
  });
  afterAll(() => harness.close());
  beforeEach(async () => {
    await harness.reset();
    admin = await signInAsAdmin(harness);
    member = await signInAsMember(harness, admin, 'member@example.com');
  });

  const asAdmin = () => ({ Authorization: `Bearer ${admin}` });
  const asMember = () => ({ Authorization: `Bearer ${member}` });

  function registerStorage(name = 'primary') {
    return harness
      .http()
      .post('/api/back-storages')
      .set(asAdmin())
      .send({ name, endpoint: 'https://s3.example.com', ...CREDENTIALS })
      .expect(201);
  }

  describe('back storages', () => {
    it('registers a backend and never hands the credentials back', async () => {
      const created = await registerStorage();

      expect(created.body).toMatchObject({
        name: 'primary',
        endpoint: 'https://s3.example.com',
        region: 'us-east-1',
        forcePathStyle: true,
        accessKeyIdHint: '••••1234',
      });
      expect(JSON.stringify(created.body)).not.toContain(CREDENTIALS.secretAccessKey);
      expect(JSON.stringify(created.body)).not.toContain(CREDENTIALS.accessKeyId);

      const fetched = await harness.http().get(`/api/back-storages/${created.body.id}`).set(asAdmin()).expect(200);
      expect(JSON.stringify(fetched.body)).not.toContain(CREDENTIALS.secretAccessKey);
    });

    it('stores the credentials as ciphertext, not as text in a column', async () => {
      await registerStorage();
      const [row] = await harness.dataSource.query(
        'SELECT access_key_id_enc, secret_access_key_enc FROM back_storages',
      );

      expect(row.access_key_id_enc).not.toContain(CREDENTIALS.accessKeyId);
      expect(row.secret_access_key_enc).not.toContain(CREDENTIALS.secretAccessKey);
      expect(row.access_key_id_enc.startsWith('v1:back_storage.access_key_id:')).toBe(true);
      expect(row.secret_access_key_enc.startsWith('v1:back_storage.secret_access_key:')).toBe(true);
    });

    it('is registered by admins and selected by everyone', async () => {
      await registerStorage();

      await harness.http().get('/api/back-storages').set(asMember()).expect(200);
      await harness
        .http()
        .post('/api/back-storages')
        .set(asMember())
        .send({ name: 'mine', endpoint: 'https://s3.example.com', ...CREDENTIALS })
        .expect(403);
    });

    it('refuses a duplicate name and a malformed endpoint', async () => {
      await registerStorage();
      await registerStorage().catch(() => undefined);

      await harness
        .http()
        .post('/api/back-storages')
        .set(asAdmin())
        .send({ name: 'primary', endpoint: 'https://s3.example.com', ...CREDENTIALS })
        .expect(409);
      await harness
        .http()
        .post('/api/back-storages')
        .set(asAdmin())
        .send({ name: 'other', endpoint: 'not-a-url', ...CREDENTIALS })
        .expect(400);
    });

    it('rotates both halves of a credential pair together or neither', async () => {
      const { body: storage } = await registerStorage();

      await harness
        .http()
        .patch(`/api/back-storages/${storage.id}`)
        .set(asAdmin())
        .send({ accessKeyId: 'AKIANEW' })
        .expect(400);

      const renamed = await harness
        .http()
        .patch(`/api/back-storages/${storage.id}`)
        .set(asAdmin())
        .send({ name: 'renamed' })
        .expect(200);
      expect(renamed.body).toMatchObject({ name: 'renamed', accessKeyIdHint: '••••1234' });

      const rotated = await harness
        .http()
        .patch(`/api/back-storages/${storage.id}`)
        .set(asAdmin())
        .send({ accessKeyId: 'AKIANEWKEY5678', secretAccessKey: 'a-new-secret' })
        .expect(200);
      expect(rotated.body.accessKeyIdHint).toBe('••••5678');
    });

    it('refuses to unregister a backend that still has buckets', async () => {
      const { body: storage } = await registerStorage();
      await harness
        .http()
        .post('/api/buckets')
        .set(asAdmin())
        .send({ name: 'photos', mode: 'external', backStorageId: storage.id, backendBucket: 'remote-photos' })
        .expect(201);

      await harness.http().delete(`/api/back-storages/${storage.id}`).set(asAdmin()).expect(409);
    });
  });

  describe('buckets', () => {
    it('creates an internal bucket with no backend at all', async () => {
      const created = await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'internal-bucket', mode: 'internal' })
        .expect(201);

      expect(created.body).toMatchObject({ mode: 'internal', backStorageId: null, backendBucket: null });
    });

    it('creates external and external-encrypted buckets against a registered backend', async () => {
      const { body: storage } = await registerStorage();

      const external = await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'plain', mode: 'external', backStorageId: storage.id, backendBucket: 'remote' })
        .expect(201);
      expect(external.body).toMatchObject({ mode: 'external', backendBucket: 'remote' });

      const encrypted = await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'sealed', mode: 'external_encrypted', backStorageId: storage.id, backendBucket: 'remote-2' })
        .expect(201);

      // The KEK is generated inside the environment and only ever stored wrapped.
      const [row] = await harness.dataSource.query('SELECT wrapped_kek FROM buckets WHERE id = $1', [
        encrypted.body.id,
      ]);
      expect(row.wrapped_kek.startsWith('v1:bucket.kek:')).toBe(true);
      expect(JSON.stringify(encrypted.body)).not.toContain('kek');
    });

    it('requires a backend for external modes and refuses one for internal', async () => {
      const { body: storage } = await registerStorage();

      await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'missing-backend', mode: 'external' })
        .expect(400);
      await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'pointless-backend', mode: 'internal', backStorageId: storage.id, backendBucket: 'x' })
        .expect(400);
    });

    it('rejects a bucket name an S3 client could not address', async () => {
      for (const name of ['AB', 'Uppercase', 'under_score', '-leading', '10.0.0.1']) {
        await harness.http().post('/api/buckets').set(asMember()).send({ name, mode: 'internal' }).expect(400);
      }
    });

    it('refuses a name already taken anywhere in the deployment', async () => {
      await harness.http().post('/api/buckets').set(asMember()).send({ name: 'taken', mode: 'internal' }).expect(201);
      await harness.http().post('/api/buckets').set(asAdmin()).send({ name: 'taken', mode: 'internal' }).expect(409);
    });

    it('will not attach a backend registered in another workspace', async () => {
      const { body: storage } = await registerStorage();
      const other = await harness.dataSource.query(
        `INSERT INTO workspaces (name, slug) VALUES ('Other', 'other') RETURNING id`,
      );
      await harness.dataSource.query('UPDATE back_storages SET workspace_id = $1 WHERE id = $2', [
        other[0].id,
        storage.id,
      ]);

      await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'borrowed', mode: 'external', backStorageId: storage.id, backendBucket: 'remote' })
        .expect(400);
    });

    it('refuses to delete an encrypted bucket whose objects would become unrecoverable', async () => {
      const { body: storage } = await registerStorage();
      const { body: bucket } = await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'sealed', mode: 'external_encrypted', backStorageId: storage.id, backendBucket: 'remote' })
        .expect(201);

      await harness.dataSource.query(
        `INSERT INTO encrypted_objects (bucket_id, object_key, backend_key, size, etag, chunk_size, wrapped_dek)
         VALUES ($1, 'a.jpg', '__swarm_encrypted/opaque', 10, 'etag', 4194304, 'wrapped')`,
        [bucket.id],
      );

      await harness.http().delete(`/api/buckets/${bucket.id}`).set(asMember()).expect(409);

      await harness.dataSource.query('DELETE FROM encrypted_objects');
      await harness.http().delete(`/api/buckets/${bucket.id}`).set(asMember()).expect(204);
    });

    it('does not show one workspace the buckets of another', async () => {
      await harness.http().post('/api/buckets').set(asMember()).send({ name: 'mine', mode: 'internal' }).expect(201);
      const other = await harness.dataSource.query(
        `INSERT INTO workspaces (name, slug) VALUES ('Other', 'other') RETURNING id`,
      );
      await harness.dataSource.query(
        `INSERT INTO buckets (workspace_id, name, mode) VALUES ($1, 'theirs', 'internal')`,
        [other[0].id],
      );

      const { body: listed } = await harness.http().get('/api/buckets').set(asMember()).expect(200);
      expect(listed.map((bucket: { name: string }) => bucket.name)).toEqual(['mine']);
    });
  });
});
