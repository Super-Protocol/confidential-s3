/**
 * The access-key envelope.
 *
 * `access_key` is base64 of a JSON array `[sa_id, evidence_token?, evidence_source?]`,
 * and `secret_key = HMAC-SHA256(salt, access_key)`. Packing the attestation token into
 * the credential itself is what lets an unmodified S3 SDK carry evidence — see
 * ADR-001 §2.
 *
 * The gateway's Rust decoder is `apps/gateway/crates/gateway-auth/src/access_key.rs`.
 * Both implementations are checked against `fixtures/access-key-vectors.json`; change
 * the format in one place and the other side's tests fail, which is the point.
 */

import { createHmac } from 'node:crypto';

export type AccessKeyPayload = {
  /** Service account id. */
  saId: string;
  /** Opaque attestation token, absent for an unconfined caller. */
  evidenceToken?: string;
  /**
   * URL the gateway dereferences the token against. May contain a `{token}`
   * placeholder; without one the token is appended as a path segment.
   */
  evidenceSource?: string;
};

/** Pack a payload into the wire form a client puts in its S3 credentials. */
export function encodeAccessKey(payload: AccessKeyPayload): string {
  const tuple = [payload.saId, payload.evidenceToken ?? null, payload.evidenceSource ?? null];
  return Buffer.from(JSON.stringify(tuple), 'utf8').toString('base64');
}

/** Inverse of {@link encodeAccessKey}. Throws on anything the gateway would reject. */
export function decodeAccessKey(accessKey: string): AccessKeyPayload {
  let json: string;
  try {
    json = Buffer.from(accessKey, 'base64').toString('utf8');
  } catch {
    throw new Error('access_key is not valid base64');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new Error('access_key is not a JSON array');
  }

  if (!Array.isArray(parsed) || parsed.length === 0) {
    throw new Error('access_key must be a non-empty JSON array');
  }
  const [saId, evidenceToken, evidenceSource] = parsed;
  if (typeof saId !== 'string') {
    throw new Error('sa_id must be a string');
  }

  return {
    saId,
    ...(typeof evidenceToken === 'string' ? { evidenceToken } : {}),
    ...(typeof evidenceSource === 'string' ? { evidenceSource } : {}),
  };
}

/**
 * Derive the S3 secret key a service account's client must sign with:
 * `secret_key = HMAC-SHA256(salt, access_key)`, hex-encoded.
 *
 * The salt is the per-account secret; only the control plane (which issues the key) and
 * the gateway (which verifies it) ever see it. Because the *whole* access key is the
 * HMAC message — evidence token included — a caller cannot swap the attestation inside
 * its credential without invalidating every signature it makes.
 *
 * The gateway's side of this is `derive_secret_key` in
 * `apps/gateway/crates/gateway-auth/src/sigv4/signature.rs`; both are checked against
 * `fixtures/access-key-vectors.json`.
 */
export function deriveSecretKey(accessKey: string, salt: string): string {
  return createHmac('sha256', salt).update(accessKey, 'utf8').digest('hex');
}
