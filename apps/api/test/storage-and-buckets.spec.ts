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

    it('takes object lock only at creation, and reports it back', async () => {
      // ADR-002 §10, which is AWS's and MinIO's restriction: a bucket created without
      // locking cannot be converted, and the answer to "I need locking here" is a new
      // bucket. There is no endpoint that could turn the flag on.
      const { body: locked } = await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({
          name: 'vault',
          mode: 'internal',
          objectLockEnabled: true,
          maxRetentionDays: 365,
          defaultRetention: { mode: 'COMPLIANCE', years: 1 },
        })
        .expect(201);

      expect(locked).toMatchObject({
        objectLockEnabled: true,
        maxRetentionDays: 365,
        defaultRetention: { mode: 'COMPLIANCE', days: null, years: 1 },
      });

      const { body: plain } = await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'plain', mode: 'internal' })
        .expect(201);
      expect(plain).toMatchObject({ objectLockEnabled: false, maxRetentionDays: null, defaultRetention: null });

      // The lock settings of a bucket that has no locking are refused rather than stored
      // and ignored — a ceiling on a bucket that cannot hold a retention promises
      // something it cannot deliver.
      await harness
        .http()
        .patch(`/api/buckets/${plain.id}/object-lock`)
        .set(asMember())
        .send({ maxRetentionDays: 30 })
        .expect(409);
      await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'confused', mode: 'internal', maxRetentionDays: 30 })
        .expect(400);
    });

    it('refuses a second bucket over a backend bucket a lock-enabled one already owns', async () => {
      // ADR-002 §9 rests the external modes' guarantee on "the gateway is the only path
      // to the backend". A second, non-lock bucket over the same (backStorageId,
      // backendBucket) is a second path *through the gateway*: a plain `delete` on that
      // name erases a locked object, with no bypass header and no lock_bypass, because
      // the request never names the bucket whose refusals would have applied.
      const { body: storage } = await registerStorage();

      const { body: locked } = await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({
          name: 'sealed-vault',
          mode: 'external',
          backStorageId: storage.id,
          backendBucket: 'shared',
          objectLockEnabled: true,
        })
        .expect(201);

      const alias = await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'alias', mode: 'external', backStorageId: storage.id, backendBucket: 'shared' })
        .expect(409);
      // The message names the bucket it collides with: an existing deployment may already
      // have such a pair, and "refused" on its own leaves the operator nothing to act on.
      expect(alias.body.message).toContain(locked.name);

      // The encrypted mode is no different — the backend sees ciphertext, but the gateway
      // deleting through a second name does not care what the bytes look like.
      const encrypted = await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'alias-sealed', mode: 'external_encrypted', backStorageId: storage.id, backendBucket: 'shared' })
        .expect(409);
      expect(encrypted.body.message).toContain(locked.name);

      // Another backend bucket on the same backend is untouched: the collision is over
      // the pair, not over the registration.
      await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'elsewhere', mode: 'external', backStorageId: storage.id, backendBucket: 'other' })
        .expect(201);
    });

    it('refuses the other ordering too, and leaves two plain buckets alone', async () => {
      // A locked bucket created over a backend bucket a plain one already uses is a lock
      // that was aliasable from the moment it existed, which is the same hole discovered
      // from the other end.
      const { body: storage } = await registerStorage();

      const { body: plain } = await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'plain-first', mode: 'external', backStorageId: storage.id, backendBucket: 'shared' })
        .expect(201);

      const refused = await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({
          name: 'vault-second',
          mode: 'external',
          backStorageId: storage.id,
          backendBucket: 'shared',
          objectLockEnabled: true,
        })
        .expect(409);
      expect(refused.body.message).toContain(plain.name);

      // And the refusal is about Object Lock, not about sharing a backend bucket: two
      // plain buckets over one have always worked and promise nothing this defends.
      await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'plain-second', mode: 'external', backStorageId: storage.id, backendBucket: 'shared' })
        .expect(201);

      // Nothing was left behind by either refusal.
      const names = (await harness.http().get('/api/buckets').set(asMember()).expect(200)).body.map(
        (bucket: { name: string }) => bucket.name,
      );
      expect(names.sort()).toEqual(['plain-first', 'plain-second']);
    });

    it('raises the retention ceiling but never lowers it', async () => {
      // ADR-002 §6.1, enforced here and not only in the console: lowering the ceiling
      // would be a way to shorten locks already in force, which is the one thing a
      // ceiling exists to prevent anyone from doing.
      const { body: bucket } = await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'vault', mode: 'internal', objectLockEnabled: true, maxRetentionDays: 30 })
        .expect(201);
      const patch = () => harness.http().patch(`/api/buckets/${bucket.id}/object-lock`).set(asMember());

      const { body: raised } = await patch().send({ maxRetentionDays: 90 }).expect(200);
      expect(raised.maxRetentionDays).toBe(90);

      await patch().send({ maxRetentionDays: 89 }).expect(409);
      await patch().send({ maxRetentionDays: 1 }).expect(409);
      // The same value is not a lowering.
      await patch().send({ maxRetentionDays: 90 }).expect(200);

      const { body: unchanged } = await harness.http().get(`/api/buckets/${bucket.id}`).set(asMember()).expect(200);
      expect(unchanged.maxRetentionDays).toBe(90);
    });

    it('edits the default retention rule, within the ceiling, and can remove it', async () => {
      const { body: bucket } = await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'vault', mode: 'internal', objectLockEnabled: true, maxRetentionDays: 400 })
        .expect(201);
      const patch = () => harness.http().patch(`/api/buckets/${bucket.id}/object-lock`).set(asMember());

      const { body: ruled } = await patch()
        .send({ defaultRetention: { mode: 'GOVERNANCE', days: 30 } })
        .expect(200);
      expect(ruled.defaultRetention).toEqual({ mode: 'GOVERNANCE', days: 30, years: null });

      // Raising the ceiling alone leaves the rule alone: an absent field is not a removal.
      const { body: stillRuled } = await patch().send({ maxRetentionDays: 500 }).expect(200);
      expect(stillRuled.defaultRetention).toEqual({ mode: 'GOVERNANCE', days: 30, years: null });

      // AWS's rule: Days and Years are mutually exclusive, and one of them is required.
      await patch()
        .send({ defaultRetention: { mode: 'GOVERNANCE', days: 30, years: 1 } })
        .expect(400);
      await patch()
        .send({ defaultRetention: { mode: 'GOVERNANCE' } })
        .expect(400);
      // A rule that could only ever breach the ceiling is refused when it is set, rather
      // than once per object written under it. 2 years is 730 days, past 500.
      await patch()
        .send({ defaultRetention: { mode: 'COMPLIANCE', years: 2 } })
        .expect(400);

      const { body: cleared } = await patch().send({ defaultRetention: null }).expect(200);
      expect(cleared.defaultRetention).toBeNull();
      expect(
        await harness.dataSource.query('SELECT * FROM object_lock_rules WHERE bucket_id = $1', [bucket.id]),
      ).toHaveLength(0);
    });

    it('refuses to delete a bucket while any object is still locked', async () => {
      // `ON DELETE CASCADE` would have made every retention and legal hold in the bucket
      // disappear with it — including a COMPLIANCE row ADR-002 §11 promises no credential
      // can lift, and on an internal bucket any workspace member can call this. A lock one
      // DELETE away from gone is not Object Lock.
      const { body: bucket } = await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'vault', mode: 'internal', objectLockEnabled: true })
        .expect(201);

      const retain = async (key: string, until: string, legalHold = false) =>
        harness.dataSource.query(
          `INSERT INTO object_retention (bucket_id, object_key, mode, retain_until, legal_hold)
           VALUES ($1, $2, 'COMPLIANCE', $3, $4)`,
          [bucket.id, key, until, legalHold],
        );

      const future = new Date(Date.now() + 86_400_000).toISOString();
      await retain('locked.bin', future);
      await harness.http().delete(`/api/buckets/${bucket.id}`).set(asMember()).expect(409);
      // Still there, retention and all.
      await harness.http().get(`/api/buckets/${bucket.id}`).set(asMember()).expect(200);

      // A legal hold has no date, so it blocks the deletion on its own.
      await harness.dataSource.query('DELETE FROM object_retention WHERE bucket_id = $1', [bucket.id]);
      await harness.dataSource.query(
        `INSERT INTO object_retention (bucket_id, object_key, legal_hold) VALUES ($1, 'held.bin', true)`,
        [bucket.id],
      );
      await harness.http().delete(`/api/buckets/${bucket.id}`).set(asMember()).expect(409);

      // An *expired* retention protects nothing, so it goes with the bucket rather than
      // blocking it forever.
      await harness.dataSource.query('DELETE FROM object_retention WHERE bucket_id = $1', [bucket.id]);
      await retain('expired.bin', new Date(Date.now() - 86_400_000).toISOString());
      await harness.http().delete(`/api/buckets/${bucket.id}`).set(asMember()).expect(204);
      expect(
        await harness.dataSource.query('SELECT * FROM object_retention WHERE bucket_id = $1', [bucket.id]),
      ).toEqual([]);
    });

    it('clears only the expired retentions, so the RESTRICT guard still has something to catch', async () => {
      // The count and the cleanup are two statements under READ COMMITTED, so a
      // `PUT ?retention` from the gateway can commit between them. An unconditional
      // `DELETE FROM object_retention` erased that live row — and RESTRICT could not stop
      // it, because the row had been deleted explicitly, which defeats the guard the
      // constraint exists for.
      //
      // The window itself cannot be opened from a single-threaded test: the count and the
      // cleanup share a predicate, so any row this test can insert is either seen by the
      // count (and refused before the cleanup runs) or expired. What is asserted instead
      // is in two halves — the cleanup's predicate, with the statement mirrored from
      // `BucketsService.remove`, and that a live row left behind makes the delete fail
      // through the *foreign key* rather than through the count, which is the path the
      // race actually takes.
      const { body: bucket } = await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'vault', mode: 'internal', objectLockEnabled: true })
        .expect(201);

      await harness.dataSource.query(
        `INSERT INTO object_retention (bucket_id, object_key, mode, retain_until)
         VALUES ($1, 'expired.bin', 'COMPLIANCE', now() - interval '1 day'),
                ($1, 'arrived.bin', 'COMPLIANCE', now() + interval '1 day')`,
        [bucket.id],
      );

      // Mirrored from BucketsService.remove. A copy, so a drift between the two would go
      // unnoticed here — which is why the second half below exercises the real endpoint.
      await harness.dataSource.query(
        `DELETE FROM object_retention
         WHERE bucket_id = $1 AND NOT (legal_hold OR retain_until > now())`,
        [bucket.id],
      );

      const rows = await harness.dataSource.query(
        'SELECT object_key FROM object_retention WHERE bucket_id = $1 ORDER BY object_key',
        [bucket.id],
      );
      expect(rows.map((row: { object_key: string }) => row.object_key)).toEqual(['arrived.bin']);

      // And with that row left behind, the bucket delete is refused — by the foreign key
      // rather than by the count, which is the path the race takes.
      await harness.http().delete(`/api/buckets/${bucket.id}`).set(asMember()).expect(409);
      await harness.http().get(`/api/buckets/${bucket.id}`).set(asMember()).expect(200);
    });

    it('keeps a live retention even if the delete guard is bypassed', async () => {
      // The foreign key is RESTRICT, so a code path that forgot the check above cannot
      // take a live lock with it either. This asserts the constraint rather than the
      // service, by deleting the row the service would have gone through.
      const { body: bucket } = await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'vault', mode: 'internal', objectLockEnabled: true })
        .expect(201);
      await harness.dataSource.query(
        `INSERT INTO object_retention (bucket_id, object_key, legal_hold) VALUES ($1, 'held.bin', true)`,
        [bucket.id],
      );

      await expect(harness.dataSource.query('DELETE FROM buckets WHERE id = $1', [bucket.id])).rejects.toThrow();
    });

    it('does not half-apply a PATCH whose rule fails validation', async () => {
      // The ceiling used to be saved before the rule was validated, so a request that
      // raised one and then failed on the other left the raise behind.
      const { body: bucket } = await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({ name: 'vault', mode: 'internal', objectLockEnabled: true, maxRetentionDays: 30 })
        .expect(201);

      await harness
        .http()
        .patch(`/api/buckets/${bucket.id}/object-lock`)
        .set(asMember())
        .send({ maxRetentionDays: 500, defaultRetention: { mode: 'GOVERNANCE', days: 30, years: 1 } })
        .expect(400);

      const { body: unchanged } = await harness.http().get(`/api/buckets/${bucket.id}`).set(asMember()).expect(200);
      expect(unchanged.maxRetentionDays).toBe(30);
      expect(unchanged.defaultRetention).toBeNull();
    });

    it('does not half-create a bucket whose rule fails validation', async () => {
      // The flag cannot be turned off after creation, so a bucket left behind with Object
      // Lock on and no rule is one the caller has to delete rather than fix.
      await harness
        .http()
        .post('/api/buckets')
        .set(asMember())
        .send({
          name: 'vault',
          mode: 'internal',
          objectLockEnabled: true,
          defaultRetention: { mode: 'GOVERNANCE', days: 30, years: 1 },
        })
        .expect(400);

      const { body: listed } = await harness.http().get('/api/buckets').set(asMember()).expect(200);
      expect(listed.map((bucket: { name: string }) => bucket.name)).not.toContain('vault');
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
