/**
 * The external buckets the suite runs against, shared by the bootstrap script (plain
 * ESM, run by node) and the specs (TypeScript, run by vitest).
 *
 * `.mjs` rather than `.ts`: `bootstrap-external.mjs` runs under plain node, before
 * vitest and its transform exist. One definition is the point — the ids here are what
 * `seed.sql` grants on, and a second copy would drift.
 */

/** The workspace `salt-full` and `salt-readonly` belong to, as seeded in `seed.sql`. */
const WORKSPACE = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

export const EXTERNAL_BUCKETS = [
  {
    /** The everyday external bucket: the same suite as `photos`, on somebody else's S3. */
    id: 'c0000000-0000-4000-8000-000000000001',
    workspace: WORKSPACE,
    name: 'outsourced',
    mode: 'external',
    backStorageId: 'd0000000-0000-4000-8000-000000000001',
    // Deliberately not the bucket's name in the gateway: the backend's name for it is
    // its own, and confusing the two is the bug this pins.
    backendBucket: 'tenant-archive',
    createdAt: '2026-09-05T14:00:00Z',
  },
  {
    /** Carries content that existed before Confidential S3 ever saw the backend. */
    id: 'c0000000-0000-4000-8000-000000000002',
    workspace: WORKSPACE,
    name: 'adopted',
    mode: 'external',
    backStorageId: 'd0000000-0000-4000-8000-000000000001',
    backendBucket: 'tenant-legacy',
    createdAt: '2026-09-06T15:00:00Z',
  },
  {
    /**
     * The same registration, in the mode where the gateway seals what it stores. The
     * object API must behave identically to the other two — which is what running the
     * CRUD, multipart and presigned suites against it proves — while the backend sees
     * only `__swarm_encrypted/` and ciphertext.
     */
    id: 'c0000000-0000-4000-8000-000000000003',
    workspace: WORKSPACE,
    name: 'sealed',
    mode: 'external_encrypted',
    backStorageId: 'd0000000-0000-4000-8000-000000000001',
    backendBucket: 'tenant-sealed',
    createdAt: '2026-09-07T16:00:00Z',
  },
  {
    /**
     * `external` with Object Lock on (ADR-002 §9, §10). The weakest of the three modes
     * for this feature — the guarantee rests on the gateway being the only path to the
     * backend — and the one a customer is most likely to pick, so the enforcement suite
     * runs against it rather than only against the strong cases.
     */
    id: 'c0000000-0000-4000-8000-000000000004',
    workspace: WORKSPACE,
    name: 'outsourced-vault',
    mode: 'external',
    backStorageId: 'd0000000-0000-4000-8000-000000000001',
    backendBucket: 'tenant-vault',
    objectLockEnabled: true,
    maxRetentionDays: 365,
    createdAt: '2026-09-08T17:00:00Z',
  },
  {
    /** The same, in the mode where the gateway seals what it stores. */
    id: 'c0000000-0000-4000-8000-000000000005',
    workspace: WORKSPACE,
    name: 'sealed-vault',
    mode: 'external_encrypted',
    backStorageId: 'd0000000-0000-4000-8000-000000000001',
    backendBucket: 'tenant-sealed-vault',
    objectLockEnabled: true,
    maxRetentionDays: 365,
    createdAt: '2026-09-09T18:00:00Z',
  },
];
