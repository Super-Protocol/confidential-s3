import { hkdfSync } from 'node:crypto';
import { open, type SealPurpose, seal } from '@confidential-s3/contracts';
import { Inject, Injectable } from '@nestjs/common';
import { APP_CONFIG, type AppConfig } from '../config/env';

const SESSION_KEY_BYTES = 32;
const SESSION_KEY_INFO = 'confidential-s3/v1/session-token';

/**
 * Everything that needs the app master key, in one place.
 *
 * The key itself is a marketplace `generated` + `sensitive` parameter materialised only
 * in a Kubernetes Secret (ADR-001 §5). Keeping it behind this service means the rest of
 * the control plane handles sealed strings and never the key, so no service is one
 * careless log line away from disclosing it.
 */
@Injectable()
export class SecretsService {
  constructor(@Inject(APP_CONFIG) private readonly config: AppConfig) {}

  seal(purpose: SealPurpose, plaintext: string): string {
    return seal(this.config.masterKey, purpose, plaintext);
  }

  open(purpose: SealPurpose, sealed: string): string {
    return open(this.config.masterKey, purpose, sealed);
  }

  /**
   * The session-token signing key, derived from the master key rather than configured
   * separately: one secret for the operator to protect, and a deployment cannot end up
   * with a strong master key and a default JWT secret.
   *
   * HKDF with a distinct `info` keeps it domain-separated from anything else the master
   * key is used for, so a session token can never be mistaken for a wrapping key.
   */
  sessionKey(): Buffer {
    return Buffer.from(hkdfSync('sha256', this.config.masterKey, Buffer.alloc(0), SESSION_KEY_INFO, SESSION_KEY_BYTES));
  }
}
