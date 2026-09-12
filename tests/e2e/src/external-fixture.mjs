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
     * Registered the same way, but in the mode the encryption stage owns. The gateway
     * must refuse it outright rather than proxy a tenant's bytes to the backend in the
     * clear — the one thing that mode exists to prevent.
     */
    id: 'c0000000-0000-4000-8000-000000000003',
    workspace: WORKSPACE,
    name: 'sealed',
    mode: 'external_encrypted',
    backStorageId: 'd0000000-0000-4000-8000-000000000001',
    backendBucket: 'tenant-sealed',
    createdAt: '2026-09-07T16:00:00Z',
  },
];
