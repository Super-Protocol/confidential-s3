/**
 * The deployment's configuration, validated once at startup.
 *
 * Every value here comes from the Helm chart, and the sensitive ones from a Kubernetes
 * Secret populated by marketplace `generated` parameters (ADR-001 §5, §7). Validation is
 * deliberately fail-fast: a control plane that starts with a 16-byte "master key" or no
 * admin address is worse than one that refuses to start.
 */

const DEFAULT_PORT = 3000;
const DEFAULT_WORKSPACE_NAME = 'Default';
const DEFAULT_BOOTSTRAP_TOKEN_TTL_HOURS = 720;
const DEFAULT_INVITE_TOKEN_TTL_HOURS = 168;
const DEFAULT_SESSION_TTL_HOURS = 12;
const DEFAULT_S3_REGION = 'us-east-1';
/**
 * The gateway's own `cache_ttl_seconds` default, which the chart also ships as `5`.
 *
 * Mirrored here because the control plane needs it to tell a bucket the data plane has
 * not synced yet from one it is genuinely refusing (see `objects/gateway-sync.ts`). A
 * deployment that raises the gateway's TTL raises this one with it; a wrong value is not
 * a failure, only a window described for the wrong number of seconds.
 */
const DEFAULT_GATEWAY_CACHE_TTL_SECONDS = 5;
const MASTER_KEY_BYTES = 32;

export type AppConfig = {
  port: number;
  databaseUrl: string;
  runMigrations: boolean;
  /** 32 bytes. Wraps bucket KEKs and seals back-storage credentials; also derives the session key. */
  masterKey: Buffer;
  bootstrap: {
    adminEmail: string;
    /** Shown to the consumer as a `type: secret` output; redeemed once at first sign-in. */
    token: string;
    workspaceName: string;
    tokenTtlHours: number;
  };
  inviteTokenTtlHours: number;
  sessionTtlHours: number;
  /**
   * The S3 data plane, as the control plane reaches it in the cluster — the console's
   * file browser goes through the gateway rather than around it (see the objects
   * module). Optional: without it the console still manages buckets, keys and users,
   * and object browsing answers 503 rather than the control plane refusing to start.
   */
  s3: {
    endpoint: string | null;
    region: string;
    /** The gateway's `cache_ttl_seconds`. `0` means it caches nothing, as the e2e suites run it. */
    cacheTtlSeconds: number;
  };
};

export class ConfigError extends Error {}

function required(env: NodeJS.ProcessEnv, key: string): string {
  const value = env[key]?.trim();
  if (!value) {
    throw new ConfigError(`${key} is required`);
  }
  return value;
}

function positiveInt(env: NodeJS.ProcessEnv, key: string, fallback: number): number {
  const raw = env[key]?.trim();
  if (!raw) return fallback;

  const value = Number(raw);
  if (!Number.isInteger(value) || value <= 0) {
    throw new ConfigError(`${key} must be a positive integer, got ${JSON.stringify(raw)}`);
  }
  return value;
}

/** Like {@link positiveInt}, but `0` is a meaningful setting rather than a mistake. */
function nonNegativeInt(env: NodeJS.ProcessEnv, key: string, fallback: number): number {
  const raw = env[key]?.trim();
  if (!raw) return fallback;

  const value = Number(raw);
  if (!Number.isInteger(value) || value < 0) {
    throw new ConfigError(`${key} must be a non-negative integer, got ${JSON.stringify(raw)}`);
  }
  return value;
}

function boolean(env: NodeJS.ProcessEnv, key: string, fallback: boolean): boolean {
  const raw = env[key]?.trim().toLowerCase();
  if (!raw) return fallback;
  if (raw === 'true' || raw === '1') return true;
  if (raw === 'false' || raw === '0') return false;
  throw new ConfigError(`${key} must be true or false, got ${JSON.stringify(raw)}`);
}

/**
 * Accept the master key as hex or base64 — the chart has no reason to care which
 * encoding a generator produced, but 32 bytes is not negotiable.
 *
 * Node's base64 decoder ignores trailing garbage rather than failing, so the decoded
 * length is checked instead of the input's shape.
 */
export function parseMasterKey(raw: string): Buffer {
  const candidates = /^[0-9a-fA-F]+$/.test(raw)
    ? [Buffer.from(raw, 'hex')]
    : [Buffer.from(raw, 'base64'), Buffer.from(raw, 'base64url')];

  const key = candidates.find((candidate) => candidate.length === MASTER_KEY_BYTES);
  if (!key) {
    throw new ConfigError(
      `MASTER_KEY must decode to ${MASTER_KEY_BYTES} bytes of hex or base64 (got ${candidates[0].length})`,
    );
  }
  return key;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const adminEmail = required(env, 'BOOTSTRAP_ADMIN_EMAIL').toLowerCase();
  if (!adminEmail.includes('@')) {
    throw new ConfigError('BOOTSTRAP_ADMIN_EMAIL must be an email address');
  }

  return {
    port: positiveInt(env, 'PORT', DEFAULT_PORT),
    databaseUrl: required(env, 'DATABASE_URL'),
    runMigrations: boolean(env, 'DB_RUN_MIGRATIONS', true),
    masterKey: parseMasterKey(required(env, 'MASTER_KEY')),
    bootstrap: {
      adminEmail,
      token: required(env, 'BOOTSTRAP_TOKEN'),
      workspaceName: env.BOOTSTRAP_WORKSPACE_NAME?.trim() || DEFAULT_WORKSPACE_NAME,
      tokenTtlHours: positiveInt(env, 'BOOTSTRAP_TOKEN_TTL_HOURS', DEFAULT_BOOTSTRAP_TOKEN_TTL_HOURS),
    },
    inviteTokenTtlHours: positiveInt(env, 'INVITE_TOKEN_TTL_HOURS', DEFAULT_INVITE_TOKEN_TTL_HOURS),
    sessionTtlHours: positiveInt(env, 'SESSION_TTL_HOURS', DEFAULT_SESSION_TTL_HOURS),
    s3: {
      endpoint: env.GATEWAY_S3_ENDPOINT?.trim() || null,
      region: env.GATEWAY_S3_REGION?.trim() || DEFAULT_S3_REGION,
      cacheTtlSeconds: nonNegativeInt(env, 'GATEWAY_CACHE_TTL_SECONDS', DEFAULT_GATEWAY_CACHE_TTL_SECONDS),
    },
  };
}

/** Injection token for {@link AppConfig}. */
export const APP_CONFIG = Symbol('APP_CONFIG');
