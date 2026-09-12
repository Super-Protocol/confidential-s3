import { randomBytes, type ScryptOptions, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

// promisify picks the shortest overload; name the one that takes options.
const scrypt = promisify(scryptCallback) as (
  password: string,
  salt: Buffer,
  keylen: number,
  options: ScryptOptions,
) => Promise<Buffer>;

/**
 * Password hashing on Node's built-in scrypt.
 *
 * Deliberately not argon2 or bcrypt: both are native modules, and this repository keeps
 * its `allowBuilds` list short on purpose (see `pnpm-workspace.yaml`) — an unreviewed
 * postinstall is arbitrary code execution in CI. scrypt is memory-hard, in the standard
 * library, and parameterised in the stored hash so the cost can be raised later without
 * invalidating existing passwords.
 *
 * Stored form: `scrypt$<N>$<r>$<p>$<base64 salt>$<base64 hash>`.
 */

const N = 2 ** 15;
const R = 8;
const P = 1;
const KEY_BYTES = 32;
const SALT_BYTES = 16;
// scrypt needs roughly 128 · N · r bytes; Node's default cap is below what N = 2^15 wants.
const MAX_MEMORY = 192 * N * R;

export const MIN_PASSWORD_LENGTH = 12;

/** The cost parameters recorded in a stored hash, so an old hash keeps verifying. */
type ScryptParams = { N: number; r: number; p: number };

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(SALT_BYTES);
  const hash = await derive(password, salt, { N, r: R, p: P });
  return ['scrypt', N, R, P, salt.toString('base64'), hash.toString('base64')].join('$');
}

/**
 * Constant-time verification. Returns false — never throws — for a malformed or absent
 * stored hash, so a user who has not redeemed their invite fails the same way as one who
 * typed the wrong password.
 */
export async function verifyPassword(password: string, stored: string | null): Promise<boolean> {
  if (!stored) return false;

  const parts = stored.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;

  const [, nRaw, rRaw, pRaw, saltRaw, hashRaw] = parts;
  const [n, r, p] = [Number(nRaw), Number(rRaw), Number(pRaw)];
  if (![n, r, p].every((value) => Number.isInteger(value) && value > 0)) return false;

  const expected = Buffer.from(hashRaw, 'base64');
  if (expected.length !== KEY_BYTES) return false;

  const actual = await derive(password, Buffer.from(saltRaw, 'base64'), { N: n, r, p });
  return timingSafeEqual(actual, expected);
}

function derive(password: string, salt: Buffer, params: ScryptParams): Promise<Buffer> {
  return scrypt(password, salt, KEY_BYTES, { ...params, maxmem: MAX_MEMORY });
}
