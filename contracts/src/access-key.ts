import { createHmac } from 'node:crypto';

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
 * Derive the secret key a client signs with: `HMAC-SHA256(salt, access_key)`, hex.
 *
 * The salt is the HMAC key and the access key the message, so the secret is bound to
 * the envelope's contents — swapping the evidence token in a credential invalidates
 * every signature made with it. Only the control plane knows the salt; it mints the
 * pair once and never stores the secret.
 *
 * The gateway's counterpart is `derive_secret_key` in
 * `apps/gateway/crates/gateway-auth/src/sigv4/signature.rs`. Both are checked against
 * the `secretKeys` vectors in `fixtures/access-key-vectors.json`.
 */
export function deriveSecretKey(accessKey: string, salt: string): string {
  return createHmac('sha256', salt).update(accessKey, 'utf8').digest('hex');
}

/** An access key and the secret derived from it, as handed to a client exactly once. */
export type Credentials = { accessKey: string; secretKey: string };

/** Mint the credential pair for a service account's current salt. */
export function buildCredentials(payload: AccessKeyPayload, salt: string): Credentials {
  const accessKey = encodeAccessKey(payload);
  return { accessKey, secretKey: deriveSecretKey(accessKey, salt) };
}
