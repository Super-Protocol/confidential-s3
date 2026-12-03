/**
 * The control plane's responses, as the console reads them.
 *
 * Hand-written rather than generated: the API is a small REST surface owned by this
 * repository, and a codegen step between two packages in the same pnpm workspace would
 * buy type safety this file already has while adding a build order to get wrong. The
 * source of truth is `apps/api/src/**\/*.view.ts` — keep the two in step.
 */

export type UserRole = 'admin' | 'user';
export type UserStatus = 'invited' | 'active' | 'disabled';
export type BucketMode = 'internal' | 'external' | 'external_encrypted';
/**
 * Mirrors `POLICY_ACTIONS` in `contracts/src/policy.ts`.
 *
 * The three `lock_*` actions are ADR-002 §8: reading a retention is not reading the
 * object, setting one is not writing it, and bypassing a governance retention is a third
 * thing that has to be grantable on its own.
 */
export type PolicyAction = 'read' | 'write' | 'delete' | 'list' | 'lock_read' | 'lock_write' | 'lock_bypass';

export type Session = {
  accessToken: string;
  expiresIn: number;
  user: { id: string; email: string; role: UserRole; workspaceId: string };
};

export type Workspace = { id: string; name: string; slug: string };

export type User = {
  id: string;
  email: string;
  role: UserRole;
  status: UserStatus;
  workspaceId: string;
  createdAt: string;
};

export type Invite = { user: User; inviteToken: string; expiresAt: string };

export type BackStorage = {
  id: string;
  name: string;
  endpoint: string;
  region: string;
  forcePathStyle: boolean;
  accessKeyIdHint: string;
  createdAt: string;
  updatedAt: string;
};

export type RetentionMode = 'GOVERNANCE' | 'COMPLIANCE';

/** A bucket's default retention rule (ADR-002 §3). Null when it has none. */
export type DefaultRetention = {
  mode: RetentionMode;
  days: number | null;
  years: number | null;
};

export type Bucket = {
  id: string;
  name: string;
  mode: BucketMode;
  backStorageId: string | null;
  backendBucket: string | null;
  workspaceId: string;
  createdAt: string;
  /** ADR-002 §10: true only if it was true when the bucket was created. */
  objectLockEnabled: boolean;
  maxRetentionDays: number | null;
  defaultRetention: DefaultRetention | null;
};

export type Grant = { bucketId: string; actions: PolicyAction[] };

export type Confinement = {
  mode: 'simple' | 'advanced';
  conditions: Record<string, unknown> | null;
  rego: string | null;
};

export type ServiceAccount = {
  id: string;
  name: string;
  description: string | null;
  enabled: boolean;
  keyIssuedAt: string;
  createdAt: string;
  grants: Grant[];
  /** Null is the documented default: an ordinary S3 credential, no attestation required. */
  confinement: Confinement | null;
};

/** Returned once, when an account is created and when its key is rotated. */
export type Credentials = { serviceAccount: ServiceAccount; accessKey: string; secretKey: string };

/**
 * An object's Object Lock state (ADR-002 §6).
 *
 * `mode` and `retainUntil` come together or not at all. `legalHold` is independent of
 * both and never expires. `protected` is the question the browser actually asks: a
 * retention whose date has passed leaves its record behind, so "has a lock" and "cannot
 * be deleted" are different things.
 */
export type ObjectLock = {
  mode: RetentionMode | null;
  retainUntil: string | null;
  legalHold: boolean;
  protected: boolean;
};

export type StorageObject = {
  key: string;
  name: string;
  size: number;
  lastModified: string | null;
  etag: string | null;
  /** Null on a bucket without locking, and on an unlocked object in one that has it. */
  lock: ObjectLock | null;
};

export type Folder = { prefix: string; name: string };

export type ObjectListing = {
  prefix: string;
  folders: Folder[];
  objects: StorageObject[];
  nextContinuationToken: string | null;
};

export type DeleteResult = { deleted: string[]; errors: { key: string; message: string }[] };
