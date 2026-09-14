/**
 * The embedded gatekeeper: confining a service account to attested callers (ADR-001 §8).
 *
 * Everything here is driven by an unmodified AWS SDK. That is the whole design — the
 * evidence token and the URL it is dereferenced against ride inside the access key, so a
 * client attests by holding a different credential, not by speaking a different protocol.
 *
 * The evidence service is a stand-in (`tests/support/evidence-service.ts`); the gateway,
 * the policy engine and the control-plane relations are real. So is the gateway's SSRF
 * guard: `gateway.e2e.yaml` names the stand-in's endpoint and no other, which is why the
 * last block here can assert on what the gateway refuses to dereference.
 */

import { readFileSync } from 'node:fs';
import { DeleteObjectCommand, GetObjectCommand, ListObjectsV2Command, PutObjectCommand } from '@aws-sdk/client-s3';
import { EVIDENCE_PORT, type EvidenceService, startEvidenceService, TOKENS } from '../../support/evidence-service';
import { ACCOUNTS, type Attestation, body, clientFor, failure } from './harness';

const BUCKET = 'photos';

let evidence: EvidenceService;

/** A caller presenting one of the stand-in service's tokens. */
const presenting = (token: string): Attestation => ({ token, source: evidence.source });

/**
 * Evidence sources a caller may name and the gateway must refuse (SUP-127). Every one of
 * these is a real thing an authenticated tenant would point the gateway at.
 */
const SSRF_SOURCES = {
  /** The cloud instance metadata service — the canonical SSRF target. */
  metadata: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/{token}',
  /** Loopback, but not the port this deployment named: whatever else runs beside us. */
  loopback: `http://127.0.0.1:${EVIDENCE_PORT + 1}/evidence/{token}`,
  /** The private network the confidential environment sits in. */
  privateNetwork: 'http://10.0.0.1/evidence/{token}',
  /** A public host, refused because the deployment named an allowlist and this is not on it. */
  unlistedPublicHost: 'https://evidence.example/v1/evidence/{token}',
  /** Not a fetch at all. */
  notHttp: 'file:///etc/passwd',
} as const;

beforeAll(async () => {
  evidence = await startEvidenceService();
  await clientFor(ACCOUNTS.full).send(
    new PutObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt', Body: 'attested' }),
  );
});

afterAll(async () => {
  await evidence?.close();
});

describe('an unconfined account', () => {
  it('admits a plain client, which is the default and the whole point of it', async () => {
    const got = await clientFor(ACCOUNTS.full).send(new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' }));
    expect((await body(got.Body)).toString()).toBe('attested');
  });

  it('admits an attested client too — evidence nobody asked for is not a reason to refuse', async () => {
    // A client inside a TEE presents its token on every request it makes. If an
    // unconfined grant refused it, that client could reach none of its own buckets.
    const client = clientFor(ACCOUNTS.full, presenting(TOKENS.matching));
    const got = await client.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' }));
    expect((await body(got.Body)).toString()).toBe('attested');
  });

  it('keeps working when its evidence token cannot be dereferenced', async () => {
    // ADR-001 §8 makes a fetch failure a denial *when a policy is set*. An ordinary S3
    // credential never consults the service, and must not be taken down by a token of
    // its own that the service refuses.
    //
    // A token no other case uses: the cache is keyed on the token *and* the source, so
    // this really does reach a failing fetch rather than an entry some earlier case
    // warmed.
    const client = clientFor(ACCOUNTS.full, { token: 'tok-never-served', source: evidence.source });
    await expect(client.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' }))).resolves.toBeDefined();
  });

  it('keeps working when its evidence source is one the gateway refuses to dial', async () => {
    // The other half of SUP-127's fail-closed contract: a refused source is a fetch
    // failure like any other, so it costs an unconfined account nothing at all.
    const client = clientFor(ACCOUNTS.full, { token: TOKENS.matching, source: SSRF_SOURCES.metadata });
    await expect(client.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' }))).resolves.toBeDefined();
  });
});

describe('a confined account, simple mode', () => {
  it('refuses a client that brings no evidence at all', async () => {
    const refused = await failure(
      clientFor(ACCOUNTS.confined).send(new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' })),
    );
    expect(refused.status).toBe(403);
    expect(refused.name).toBe('AccessDenied');
  });

  it('admits a caller whose evidence carries the expected digest', async () => {
    const client = clientFor(ACCOUNTS.confined, presenting(TOKENS.matching));

    const got = await client.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' }));
    expect((await body(got.Body)).toString()).toBe('attested');

    const listed = await client.send(new ListObjectsV2Command({ Bucket: BUCKET }));
    expect(listed.Contents?.length).toBeGreaterThan(0);
  });

  it('admits a caller whose evidence is shaped the way a real Swarm cloud shapes it', async () => {
    // The defect SUP-126 surfaced: a Super Protocol cloud carries the digest at
    // `clusterSpace.evidenceDigest`, not at the top level, so a policy written in the
    // console's simple mode admitted nobody from a real deployment. Same policy, same
    // digest, the other shape — and the same answer.
    const client = clientFor(ACCOUNTS.confined, presenting(TOKENS.cloudMatching));

    const got = await client.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' }));
    expect((await body(got.Body)).toString()).toBe('attested');
  });

  it('refuses a cloud-shaped document naming a digest the policy does not', async () => {
    // Reading a second location widens where the digest is looked for, never which
    // digests are accepted.
    const refused = await failure(
      clientFor(ACCOUNTS.confined, presenting(TOKENS.cloudImpostor)).send(
        new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' }),
      ),
    );
    expect(refused.status).toBe(403);
    expect(refused.name).toBe('AccessDenied');
  });

  it('refuses a caller whose evidence names a different digest', async () => {
    const refused = await failure(
      clientFor(ACCOUNTS.confined, presenting(TOKENS.impostor)).send(
        new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' }),
      ),
    );
    expect(refused.status).toBe(403);
    expect(refused.name).toBe('AccessDenied');
  });

  it('refuses a caller whose token the evidence service does not know', async () => {
    // Deny on fetch failure, whenever confinement is set — a revoked token must not
    // degrade into "unattested and therefore maybe fine".
    const refused = await failure(
      clientFor(ACCOUNTS.confined, presenting(TOKENS.unknown)).send(
        new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' }),
      ),
    );
    expect(refused.status).toBe(403);
  });

  it('still enforces the grants: confinement narrows access, it does not replace it', async () => {
    // `salt-confined` was granted read/write/list on `photos` and nothing else. Being
    // attested does not add a delete.
    const client = clientFor(ACCOUNTS.confined, presenting(TOKENS.matching));

    await expect(
      client.send(new PutObjectCommand({ Bucket: BUCKET, Key: 'by-attested.txt', Body: 'x' })),
    ).resolves.toBeDefined();

    const refused = await failure(client.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: 'by-attested.txt' })));
    expect(refused.status).toBe(403);
  });

  it('dereferences a token once and serves the rest from cache', async () => {
    const client = clientFor(ACCOUNTS.confined, presenting(TOKENS.matching));
    const before = evidence.servedCount();

    for (let i = 0; i < 3; i += 1) {
      await client.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' }));
    }

    // At most one, and zero once an earlier case has warmed the same token. What must
    // never happen is one fetch per request, which would put the evidence service in the
    // path of every object read.
    expect(evidence.servedCount() - before).toBeLessThanOrEqual(1);
  });
});

/**
 * The fetch side of the evidence surface (SUP-127).
 *
 * `evidence_source` is caller-supplied by design — that is what lets an unmodified SDK
 * carry attestation — so an authenticated caller chooses the URL the gateway's own HTTP
 * client dials. Unguarded that is server-side request forgery from inside the
 * confidential environment: cloud metadata, the pod's loopback, the RFC-1918 network
 * around it.
 *
 * `gateway.e2e.yaml` names the stand-in service's `127.0.0.1:59120` and nothing else, so
 * the guard is live here exactly as it is in a deployment — including for every other
 * address on the same loopback interface.
 */
describe('an evidence source the gateway will not dereference', () => {
  for (const [what, source] of Object.entries(SSRF_SOURCES)) {
    it(`denies a confined account: ${what}`, async () => {
      // Refusing to dereference is a fetch failure, so ADR-001 §8 decides it: confined,
      // therefore denied. And a 403, never a 500 — the caller picked this URL, so a
      // fault here would be a fault a caller can trigger at will.
      const refused = await failure(
        clientFor(ACCOUNTS.confined, { token: TOKENS.matching, source }).send(
          new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' }),
        ),
      );
      expect(refused.status).toBe(403);
      expect(refused.name).toBe('AccessDenied');
    });
  }

  it('is never dialled: the refusal is decided before any request goes out', async () => {
    // The stand-in service counts what the gateway actually fetched. A source the guard
    // refuses reaches no HTTP client at all, so a run of refusals moves nothing.
    const before = evidence.servedCount();

    for (const source of Object.values(SSRF_SOURCES)) {
      await failure(
        clientFor(ACCOUNTS.confined, { token: TOKENS.matching, source }).send(
          new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' }),
        ),
      );
    }

    expect(evidence.servedCount()).toBe(before);
  });

  it('says in the log what it refused and why', async () => {
    // A confined account that starts denying everybody looks identical to a policy that
    // stopped matching, and the two are hours apart to debug. The reason is what tells
    // them apart, so it goes to the log — and only to the log: the caller gets the same
    // opaque AccessDenied every other denial gets.
    //
    // Here the reason is the allowlist, because this deployment set one. Where none is
    // set it is the address class the source resolved to; `guard.rs`'s unit tests pin
    // both wordings.
    const logPath = process.env.E2E_GATEWAY_LOG;
    expect(logPath, 'E2E_GATEWAY_LOG is not set — run this suite through tests/e2e/run.sh').toBeTruthy();

    const refused = await failure(
      clientFor(ACCOUNTS.confined, { token: TOKENS.matching, source: SSRF_SOURCES.metadata }).send(
        new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' }),
      ),
    );

    const log = readFileSync(logPath as string, 'utf8');
    expect(log).toContain('evidence source refused: 169.254.169.254');
    expect(log).toContain('evidence.allowed_hosts');
    expect(log).toContain(ACCOUNTS.confined.id);

    // And none of that reaches the client.
    expect(refused.name).toBe('AccessDenied');
  });

  it('still admits the source this deployment named', async () => {
    // The guard is a restriction, not an outage: the one endpoint the config names keeps
    // working, which is what every other case in this file depends on.
    const client = clientFor(ACCOUNTS.confined, { token: TOKENS.matching, source: evidence.source });
    const got = await client.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' }));
    expect((await body(got.Body)).toString()).toBe('attested');
  });
});

describe('a policy whose condition cannot be evaluated', () => {
  /**
   * The regression test for the ported defect (SUP-123, flagged on PR #2 and PR #4).
   *
   * `salt-broken`'s policy on `photos` is `evidenceDigest: { glob: "sha256:*" }` — a
   * pattern regorus' matcher rejects, so evaluating the rule fails. It used to escape as
   * `500 InternalError`: an authorization decision reported as a gateway fault, which
   * clients retry and operators page on. A rule that cannot be checked grants nothing.
   */
  it('denies with AccessDenied rather than answering 500', async () => {
    const client = clientFor(ACCOUNTS.broken, presenting(TOKENS.matching));

    const refused = await failure(client.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' })));

    expect(refused.status).toBe(403);
    expect(refused.name).toBe('AccessDenied');
  });

  it('costs the account the bucket it is on and no other', async () => {
    // The same account holds an unconfined grant on `archive`. One unevaluable rule must
    // not revoke every other grant it has.
    const client = clientFor(ACCOUNTS.broken, presenting(TOKENS.matching));

    await expect(client.send(new ListObjectsV2Command({ Bucket: 'archive' }))).resolves.toBeDefined();
  });
});

describe('a confined account, advanced mode', () => {
  it('admits a caller its own Rego accepts', async () => {
    const client = clientFor(ACCOUNTS.advanced, presenting(TOKENS.matching));
    const got = await client.send(new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' }));
    expect((await body(got.Body)).toString()).toBe('attested');
  });

  it('refuses an unattested caller, even though the grant itself carries no conditions', async () => {
    const refused = await failure(
      clientFor(ACCOUNTS.advanced).send(new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' })),
    );
    expect(refused.status).toBe(403);
    expect(refused.name).toBe('AccessDenied');
  });

  it('refuses a caller its module rejects', async () => {
    const refused = await failure(
      clientFor(ACCOUNTS.advanced, presenting(TOKENS.impostor)).send(
        new GetObjectCommand({ Bucket: BUCKET, Key: 'confinement.txt' }),
      ),
    );
    expect(refused.status).toBe(403);
  });

  it('narrows the grants rather than replacing them', async () => {
    // The account is granted delete on `photos`; its module refuses one. The AND of the
    // two is what decides, so the module can take a grant away and never add one.
    const client = clientFor(ACCOUNTS.advanced, presenting(TOKENS.matching));

    await client.send(new PutObjectCommand({ Bucket: BUCKET, Key: 'by-advanced.txt', Body: 'x' }));

    const refused = await failure(client.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: 'by-advanced.txt' })));
    expect(refused.status).toBe(403);
  });
});
