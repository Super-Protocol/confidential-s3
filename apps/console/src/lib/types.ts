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
export type PolicyAction = 'read' | 'write' | 'delete' | 'list';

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

export type Bucket = {
  id: string;
  name: string;
  mode: BucketMode;
  backStorageId: string | null;
  backendBucket: string | null;
  workspaceId: string;
  createdAt: string;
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

export type StorageObject = {
  key: string;
  name: string;
  size: number;
  lastModified: string | null;
  etag: string | null;
};

export type Folder = { prefix: string; name: string };

export type ObjectListing = {
  prefix: string;
  folders: Folder[];
  objects: StorageObject[];
  nextContinuationToken: string | null;
};

export type DeleteResult = { deleted: string[]; errors: { key: string; message: string }[] };
