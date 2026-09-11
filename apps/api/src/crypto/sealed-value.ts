import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

/**
 * The at-rest envelope for a secret the control plane stores in Postgres: back-storage
 * credentials, and (in the encryption stage) wrapped bucket KEKs.
 *
 * Wire format, one line of ASCII so it lives in a `text` column:
 *
 *     v1:<purpose>:<base64url(iv ‖ tag ‖ ciphertext)>       iv 12 bytes, tag 16 bytes
 *
 * `:` separates, not `.`: a purpose contains dots and base64url never contains either,
 * so this is the separator that keeps the three fields unambiguous.
 *
 * AES-256-GCM under the app master key, with the purpose string as additional
 * authenticated data. The purpose is both in the clear and in the AAD, so a ciphertext
 * lifted from one column and pasted into another fails to authenticate rather than
 * decrypting into the wrong meaning.
 *
 * The gateway will have to open these too — it reads back-storage credentials through
 * `gateway_buckets` — so the format is specified in
 * `docs/contracts/control-plane-state.md`. There is no Rust implementation yet and so
 * no cross-language vectors: when the external-mode stage adds one, it should bring a
 * `contracts/fixtures/sealed-value-vectors.json` that both sides test against, the way
 * `access-key-vectors.json` pins the credential format.
 */

const VERSION = 'v1';
const SEPARATOR = ':';
const IV_BYTES = 12;
const TAG_BYTES = 16;

/** What a sealed value is for. Part of the AAD, so it cannot be changed after sealing. */
export type SealPurpose = 'back_storage.access_key_id' | 'back_storage.secret_access_key' | 'bucket.kek';

export class SealedValueError extends Error {}

export function seal(masterKey: Buffer, purpose: SealPurpose, plaintext: string): string {
  // A fresh IV per call: AES-GCM loses all its guarantees if one is ever reused under
  // the same key, and there is no reason here to want a deterministic ciphertext.
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv('aes-256-gcm', masterKey, iv);
  cipher.setAAD(Buffer.from(aad(purpose), 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const body = Buffer.concat([iv, cipher.getAuthTag(), ciphertext]);
  return `${VERSION}${SEPARATOR}${purpose}${SEPARATOR}${body.toString('base64url')}`;
}

export function open(masterKey: Buffer, purpose: SealPurpose, sealed: string): string {
  const parts = sealed.split(SEPARATOR);
  if (parts.length !== 3) {
    throw new SealedValueError('sealed value is malformed');
  }
  const [version, storedPurpose, body] = parts;

  if (version !== VERSION) {
    throw new SealedValueError(`unsupported sealed-value version ${JSON.stringify(version)}`);
  }
  // Checked before decrypting for a clear error, and again by the AAD, which is what
  // actually enforces it.
  if (storedPurpose !== purpose) {
    throw new SealedValueError(`sealed value is for ${JSON.stringify(storedPurpose)}, not ${JSON.stringify(purpose)}`);
  }

  const decoded = Buffer.from(body, 'base64url');
  if (decoded.length < IV_BYTES + TAG_BYTES) {
    throw new SealedValueError('sealed value is truncated');
  }

  const decipher = createDecipheriv('aes-256-gcm', masterKey, decoded.subarray(0, IV_BYTES));
  decipher.setAAD(Buffer.from(aad(purpose), 'utf8'));
  decipher.setAuthTag(decoded.subarray(IV_BYTES, IV_BYTES + TAG_BYTES));

  try {
    return Buffer.concat([decipher.update(decoded.subarray(IV_BYTES + TAG_BYTES)), decipher.final()]).toString('utf8');
  } catch {
    // Wrong master key, wrong purpose, or tampering — none of which the caller can act
    // on differently, and distinguishing them would leak which one it was.
    throw new SealedValueError('sealed value failed authentication');
  }
}

function aad(purpose: SealPurpose): string {
  return `confidential-s3/${VERSION}/${purpose}`;
}
