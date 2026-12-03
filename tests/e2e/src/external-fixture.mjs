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
     * Object Lock on an `external` bucket (ADR-002 §9 and §10). The lock surface has to
     * answer identically whichever mode a customer picked — the mode decides where the
     * bytes live and what a backend-credential holder can still do to them, not what the
     * S3 API says — so the lock and versioning suites run over one bucket per mode.
     *
     * Created with the flag on, like `vault`: locking cannot be turned on afterwards.
     */
    id: 'c0000000-0000-4000-8000-000000000004',
    workspace: WORKSPACE,
    name: 'vault-external',
    mode: 'external',
    backStorageId: 'd0000000-0000-4000-8000-000000000001',
    backendBucket: 'tenant-vault',
    createdAt: '2026-09-08T17:00:00Z',
    objectLock: true,
    maxRetentionDays: 365,
  },
  {
    /** The same, in the mode where the backend holds ciphertext under opaque names. */
    id: 'c0000000-0000-4000-8000-000000000005',
    workspace: WORKSPACE,
    name: 'vault-sealed',
    mode: 'external_encrypted',
    backStorageId: 'd0000000-0000-4000-8000-000000000001',
    backendBucket: 'tenant-vault-sealed',
    createdAt: '2026-09-09T18:00:00Z',
    objectLock: true,
    maxRetentionDays: 365,
  },
];
