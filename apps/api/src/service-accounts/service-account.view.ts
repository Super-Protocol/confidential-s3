import type { PolicyAction, PolicyConditions } from '@confidential-s3/contracts';
import type { ConfinementPolicy, ServiceAccount, ServiceAccountGrant } from '../db/entities';

export type GrantView = { bucketId: string; actions: PolicyAction[] };

export type ConfinementView = {
  mode: 'simple' | 'advanced';
  conditions: PolicyConditions | null;
  rego: string | null;
};

export type ServiceAccountView = {
  id: string;
  name: string;
  description: string | null;
  enabled: boolean;
  keyIssuedAt: Date;
  createdAt: Date;
  grants: GrantView[];
  /** Null means unconfined — the documented default, an ordinary S3 credential. */
  confinement: ConfinementView | null;
};

/**
 * Credentials, returned exactly once — when the account is created and when its key is
 * rotated. Only the salt is stored, so there is no endpoint that can show them again.
 */
export type CredentialsView = {
  serviceAccount: ServiceAccountView;
  accessKey: string;
  secretKey: string;
};

export function toGrantView(grant: ServiceAccountGrant): GrantView {
  return { bucketId: grant.bucketId, actions: grant.actions };
}

export function toConfinementView(policy: ConfinementPolicy): ConfinementView {
  return { mode: policy.mode, conditions: policy.conditions, rego: policy.rego };
}

export function toServiceAccountView(sa: ServiceAccount): ServiceAccountView {
  return {
    id: sa.id,
    name: sa.name,
    description: sa.description,
    enabled: sa.enabled,
    keyIssuedAt: sa.keyIssuedAt,
    createdAt: sa.createdAt,
    grants: (sa.grants ?? []).map(toGrantView),
    confinement: sa.confinement ? toConfinementView(sa.confinement) : null,
  };
}
